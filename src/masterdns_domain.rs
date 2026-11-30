use std::collections::{HashMap, HashSet};

pub const ACTION_FORMAT_ERROR: u8 = 0;
pub const ACTION_NO_DATA: u8 = 1;
pub const ACTION_PROCESS: u8 = 2;

pub const DNS_RECORD_TYPE_TXT: u16 = 16;

#[derive(Default)]
struct DomainNode {
    children: HashMap<String, DomainNode>,
    domain: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchDecision {
    pub action: u8,
    pub reason: &'static str,
    pub request_name: String,
    pub base_domain: String,
    pub labels: String,
}

pub struct DomainMatcherCore {
    allowed_domains: Vec<String>,
    root: Option<DomainNode>,
    min_label_length: usize,
}

fn normalize_domain(domain: &str) -> String {
    let trimmed = domain.trim().to_lowercase();
    trimmed.strip_suffix('.').unwrap_or(&trimmed).to_string()
}

fn normalize_parsed_domain(domain: &str) -> &str {
    domain.strip_suffix('.').unwrap_or(domain)
}

fn strip_label_dots(labels: &str) -> String {
    if !labels.contains('.') {
        return labels.to_string();
    }
    let mut out = String::with_capacity(labels.len());
    for b in labels.bytes() {
        if b != b'.' {
            out.push(b as char);
        }
    }
    out
}

impl DomainMatcherCore {
    pub fn new(domains: &[&str], min_label_length: usize) -> Self {
        let min_len = if min_label_length < 1 { 3 } else { min_label_length };
        let mut unique = HashSet::with_capacity(domains.len());
        for &d in domains {
            let norm = normalize_domain(d);
            if norm.is_empty() || norm == "." {
                continue;
            }
            unique.insert(norm);
        }
        let mut normalized: Vec<String> = unique.into_iter().collect();
        normalized.sort_by(|a, b| {
            if a.len() == b.len() {
                a.cmp(b)
            } else {
                b.len().cmp(&a.len())
            }
        });

        let root = if normalized.is_empty() {
            None
        } else {
            let mut r = DomainNode::default();
            for d in &normalized {
                let mut node = &mut r;
                let mut offset = d.len();
                while offset > 0 {
                    let prefix = &d[..offset];
                    let start_opt = prefix.rfind('.');
                    let label_start = match start_opt {
                        Some(s) => s + 1,
                        None => 0,
                    };
                    let label = &d[label_start..offset];
                    node = node.children.entry(label.to_string()).or_default();
                    match start_opt {
                        Some(s) => offset = s,
                        None => break,
                    }
                }
                node.domain = d.clone();
            }
            Some(r)
        };

        Self {
            allowed_domains: normalized,
            root,
            min_label_length: min_len,
        }
    }

    pub fn domains(&self) -> &[String] {
        &self.allowed_domains
    }

    fn find_allowed(&self, request_name: &str) -> Option<(&str, String)> {
        let root = self.root.as_ref()?;
        if request_name.is_empty() {
            return None;
        }
        let mut node = root;
        let mut offset = request_name.len();
        let mut base_domain: Option<&str> = None;
        let mut matched_pos: Option<usize> = None;

        while offset > 0 {
            let prefix = &request_name[..offset];
            let start_opt = prefix.rfind('.');
            let label_start = match start_opt {
                Some(s) => s + 1,
                None => 0,
            };
            let label = &request_name[label_start..offset];
            let Some(child) = node.children.get(label) else {
                break;
            };
            node = child;
            if !node.domain.is_empty() {
                base_domain = Some(&node.domain);
                matched_pos = Some(label_start);
            }
            match start_opt {
                Some(s) => offset = s,
                None => break,
            }
        }

        let pos = matched_pos?;
        let base = base_domain?;
        if pos == 0 {
            return Some((base, String::new()));
        }
        let raw_labels = &request_name[..pos - 1];
        Some((base, strip_label_dots(raw_labels)))
    }

    pub fn match_question(&self, has_question: bool, qname: &str, qtype: u16) -> MatchDecision {
        if !has_question {
            return MatchDecision {
                action: ACTION_FORMAT_ERROR,
                reason: "missing-question",
                request_name: String::new(),
                base_domain: String::new(),
                labels: String::new(),
            };
        }
        let request_name = normalize_parsed_domain(qname);
        if request_name.is_empty() || request_name == "." {
            return MatchDecision {
                action: ACTION_FORMAT_ERROR,
                reason: "empty-qname",
                request_name: String::new(),
                base_domain: String::new(),
                labels: String::new(),
            };
        }
        let Some((base_domain, labels)) = self.find_allowed(request_name) else {
            return MatchDecision {
                action: ACTION_NO_DATA,
                reason: "unauthorized-domain",
                request_name: request_name.to_string(),
                base_domain: String::new(),
                labels: String::new(),
            };
        };
        if qtype != DNS_RECORD_TYPE_TXT {
            return MatchDecision {
                action: ACTION_NO_DATA,
                reason: "unsupported-qtype",
                request_name: request_name.to_string(),
                base_domain: base_domain.to_string(),
                labels: String::new(),
            };
        }
        if labels.is_empty() {
            return MatchDecision {
                action: ACTION_NO_DATA,
                reason: "missing-vpn-labels",
                request_name: request_name.to_string(),
                base_domain: base_domain.to_string(),
                labels: String::new(),
            };
        }
        if labels.len() < self.min_label_length {
            return MatchDecision {
                action: ACTION_NO_DATA,
                reason: "labels-too-short",
                request_name: request_name.to_string(),
                base_domain: base_domain.to_string(),
                labels,
            };
        }
        MatchDecision {
            action: ACTION_PROCESS,
            reason: "matched-vpn-domain",
            request_name: request_name.to_string(),
            base_domain: base_domain.to_string(),
            labels,
        }
    }
}
