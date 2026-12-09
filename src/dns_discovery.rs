use std::collections::HashMap;

/// Fragt den TXT-Record `_rustdesk.<domain>` über den nativen System-DNS-Resolver ab
/// und aktualisiert bei gültigem `v=rd1`-Eintrag atomar die Server-Optionen.
pub fn discover_and_apply_from_email(email: &str) {
    let domain = match email.rsplit_once('@') {
        Some((_, d)) if !d.trim().is_empty() && d.contains('.') => d.trim().to_lowercase(),
        _ => return,
    };

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let current_options = crate::ipc::get_options();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let current_options = hbb_common::config::Config::get_options();

    // Sicherheit/Upstream-Schutz: Manuell gesetzte Server nicht ungefragt überschreiben
    let has_manual_server = current_options
        .get("custom-rendezvous-server")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        || current_options
            .get("api-server")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
    let was_dns_configured = current_options
        .get("dns-discovery-domain")
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    if has_manual_server && !was_dns_configured {
        return;
    }

    let query_name = format!("_rustdesk.{}", domain.trim_end_matches('.'));
    let txt_records = query_system_txt(&query_name);

    for txt in txt_records {
        if let Some(parsed) = parse_rd1_txt(&txt) {
            let mut new_options = current_options.clone();
            if let Some(id) = parsed.get("id") {
                new_options.insert("custom-rendezvous-server".to_string(), id.clone());
            }
            if let Some(relay) = parsed.get("relay") {
                new_options.insert("relay-server".to_string(), relay.clone());
            }
            if let Some(api) = parsed.get("api") {
                new_options.insert("api-server".to_string(), api.clone());
            }
            if let Some(key) = parsed.get("key") {
                new_options.insert("key".to_string(), key.clone());
            }
            new_options.insert("dns-discovery-domain".to_string(), domain);
            let _ = crate::ui_interface::try_set_options(new_options);
            break;
        }
    }
}

#[cfg(target_os = "windows")]
fn query_system_txt(name: &str) -> Vec<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[repr(C)]
    struct DnsTxtData {
        dw_string_count: u32,
        p_string_array: [*mut u16; 1],
    }

    #[repr(C)]
    struct DnsRecordW {
        p_next: *mut DnsRecordW,
        p_name: *mut u16,
        w_type: u16,
        w_data_length: u16,
        flags: u32,
        dw_ttl: u32,
        dw_reserved: u32,
        data: DnsTxtData,
    }

    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsQuery_W(
            pszName: *const u16,
            wType: u16,
            Options: u32,
            pExtra: *mut std::ffi::c_void,
            ppQueryResults: *mut *mut DnsRecordW,
            pReserved: *mut std::ffi::c_void,
        ) -> i32;
        fn DnsRecordListFree(pRecordList: *mut DnsRecordW, FreeType: i32);
    }

    let wide_name: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
    let mut results_ptr: *mut DnsRecordW = ptr::null_mut();
    let status = unsafe {
        DnsQuery_W(
            wide_name.as_ptr(),
            16, // DNS_TYPE_TEXT
            0,  // DNS_QUERY_STANDARD (nutzt System-DNS)
            ptr::null_mut(),
            &mut results_ptr,
            ptr::null_mut(),
        )
    };

    let mut records = Vec::new();
    if status == 0 && !results_ptr.is_null() {
        let mut curr = results_ptr;
        while !curr.is_null() {
            unsafe {
                if (*curr).w_type == 16 {
                    let count = (*curr).data.dw_string_count as usize;
                    let ptrs =
                        std::slice::from_raw_parts((*curr).data.p_string_array.as_ptr(), count);
                    let mut combined = String::new();
                    for &p in ptrs {
                        if !p.is_null() {
                            let mut len = 0;
                            while *p.add(len) != 0 {
                                len += 1;
                            }
                            let slice = std::slice::from_raw_parts(p, len);
                            combined.push_str(&String::from_utf16_lossy(slice));
                        }
                    }
                    if !combined.is_empty() {
                        records.push(combined);
                    }
                }
                curr = (*curr).p_next;
            }
        }
        unsafe { DnsRecordListFree(results_ptr, 1) };
    }
    records
}

#[cfg(target_os = "android")]
fn query_system_txt(name: &str) -> Vec<String> {
    use std::net::UdpSocket;
    use std::time::Duration;

    let mut pkt = Vec::with_capacity(512);
    // DNS Header: ID=0x1337, RD=1, QDCOUNT=1
    pkt.extend_from_slice(&[0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Vec::new();
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x10, 0x00, 0x01]); // QTYPE=TXT (16), QCLASS=IN (1)

    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));

    let mut buf = [0u8; 4096];
    for resolver in ["8.8.8.8:53", "1.1.1.1:53"] {
        if sock.send_to(&pkt, resolver).is_ok() {
            if let Ok((len, _)) = sock.recv_from(&mut buf) {
                if len > 12 {
                    let res = parse_dns_wire_txt(&buf[..len]);
                    if !res.is_empty() {
                        return res;
                    }
                }
            }
        }
    }
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "android")))]
fn query_system_txt(name: &str) -> Vec<String> {
    use std::ffi::{c_char, c_int, CString};

    #[cfg(target_os = "macos")]
    #[link(name = "resolv")]
    extern "C" {
        fn res_query(
            dname: *const c_char,
            class: c_int,
            rtype: c_int,
            answer: *mut u8,
            anslen: c_int,
        ) -> c_int;
    }

    #[cfg(target_os = "linux")]
    #[link(name = "resolv")]
    extern "C" {
        #[link_name = "__res_query"]
        fn res_query(
            dname: *const c_char,
            class: c_int,
            rtype: c_int,
            answer: *mut u8,
            anslen: c_int,
        ) -> c_int;
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    extern "C" {
        fn res_query(
            dname: *const c_char,
            class: c_int,
            rtype: c_int,
            answer: *mut u8,
            anslen: c_int,
        ) -> c_int;
    }

    let c_name = match CString::new(name) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    let mut buf = vec![0u8; 4096];
    let len = unsafe {
        res_query(
            c_name.as_ptr(),
            1,  // IN
            16, // TXT
            buf.as_mut_ptr(),
            buf.len() as c_int,
        )
    };
    if len <= 12 {
        return Vec::new();
    }
    parse_dns_wire_txt(&buf[..len as usize])
}

#[cfg(not(target_os = "windows"))]
fn parse_dns_wire_txt(pkt: &[u8]) -> Vec<String> {
    let mut records = Vec::new();
    if pkt.len() < 12 {
        return records;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;

    // Question Section überspringen
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos);
        if pos + 4 > pkt.len() {
            return records;
        }
        pos += 4;
    }

    // Answer Section lesen
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos);
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 16 {
            let end = pos + rdlen;
            let mut p = pos;
            let mut combined = String::new();
            while p < end {
                let slen = pkt[p] as usize;
                p += 1;
                if p + slen > end {
                    break;
                }
                combined.push_str(&String::from_utf8_lossy(&pkt[p..p + slen]));
                p += slen;
            }
            if !combined.is_empty() {
                records.push(combined);
            }
        }
        pos += rdlen;
    }
    records
}

#[cfg(not(target_os = "windows"))]
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> usize {
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return pos + 1;
        }
        if (len & 0xC0) == 0xC0 {
            return pos + 2;
        }
        pos += 1 + len as usize;
    }
    pos
}

fn parse_rd1_txt(txt: &str) -> Option<HashMap<String, String>> {
    let mut map = HashMap::new();
    for part in txt.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    if map.get("v").map(|v| v == "rd1").unwrap_or(false) {
        Some(map)
    } else {
        None
    }
}
