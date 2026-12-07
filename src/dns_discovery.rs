use hickory_resolver::Resolver;
use std::collections::HashMap;

/// Fragt den TXT-Record `_rustdesk.<domain>` ab und aktualisiert bei gültigem
/// `v=rd1`-Eintrag atomar die Server-Optionen.
pub fn discover_and_apply_from_email(email: &str) {
    let domain = match email.rsplit_once('@') {
        Some((_, d)) if !d.trim().is_empty() && d.contains('.') => d.trim().to_lowercase(),
        _ => return,
    };

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let current_options = crate::ipc::get_options();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let current_options = hbb_common::config::Config::get_options();

    // Sicherheit/Upstream-Schutz: Wenn bereits ein eigener Server oder API-Server
    // manuell konfiguriert ist, nicht ungefragt überschreiben.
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

    let query_name = format!("_rustdesk.{}.", domain.trim_end_matches('.'));
    let resolver = match Resolver::builder_tokio() {
        Ok(b) => b.build(),
        Err(_) => return,
    };

    let txt_records: Vec<String> = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt.block_on(async {
            match tokio::time::timeout(
                std::time::Duration::from_secs(3),
                resolver.txt_lookup(query_name),
            )
            .await
            {
                Ok(Ok(lookup)) => lookup
                    .iter()
                    .map(|rdata| {
                        rdata
                            .txt_data()
                            .iter()
                            .map(|bytes| String::from_utf8_lossy(bytes))
                            .collect::<String>()
                    })
                    .collect(),
                _ => Vec::new(),
            }
        }),
        Err(_) => return,
    };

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
