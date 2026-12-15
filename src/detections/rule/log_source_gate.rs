//! Log-source prefilter: skips rule/record pairs that a rule's log-source selection rejects.
//!
//! Converted Sigma rules have the condition `<log-source selection> and (<original condition>)`,
//! where the log-source selection holds the Channel and usually the EventIDs. A record whose
//! Channel or EventID that selection rejects can never match the rule, yet every rule used to be
//! evaluated against every record: on scans of many logs 85-97% of all evaluations were such
//! records, 60-80% of the rule-matching CPU (Yamato-Security/hayabusa#1980).
//!
//! The gate mirrors the selection's leaves exactly, so a skipped record is one the rule itself
//! would reject:
//! - Channel: a plain value is compared with `fast_match::eq_ignore_case` (ASCII
//!   case-insensitive, equal length), so both sides are ASCII-lowercased here.
//! - EventID: an integer is compared as its decimal string, a digit string as itself.
//! - Both are read with the same `EvtxRecordInfo::get_value` lookups the leaves use. A record
//!   without the field fails the leaf, and is in no candidate list here.

use hashbrown::HashMap;
use yaml_rust2::Yaml;

use crate::detections::detection::EvtxRecordInfo;

/// The Channels (and EventIDs) a rule's log-source selection admits.
#[derive(Clone, Debug, PartialEq)]
pub struct LogSourceGate {
    /// ASCII-lowercased, sorted, without duplicates.
    channels: Vec<String>,
    /// Sorted, without duplicates. None when the selection does not constrain EventID in a form
    /// mirrored here; the gate then admits every EventID of its channels.
    event_ids: Option<Vec<String>>,
}

impl LogSourceGate {
    /// Returns the gate of a rule whose condition is `<name> and <rest>`, with all of `<rest>`
    /// ANDed to `<name>`, and whose `<name>` selection is a single map with a plain `Channel`
    /// value or list. Every other rule (top-level `or`, aggregation, a leading `not`, a Channel
    /// with a modifier, wildcard or escape, a selection given as a list of maps, a correlation
    /// rule, ...) gets None and is evaluated against every record.
    pub fn from_rule(rule_yaml: &Yaml) -> Option<LogSourceGate> {
        let detection = &rule_yaml["detection"];
        let name = gated_selection_name(detection["condition"].as_str()?)?;
        let selection = detection[name].as_hash()?;

        let channel = selection.get(&Yaml::String("Channel".to_string()))?;
        let mut channels = match channel {
            Yaml::String(value) => vec![value.clone()],
            Yaml::Array(values) => values
                .iter()
                .map(|value| value.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()?,
            _ => return None,
        };
        // Sigma wildcards and escapes take the leaf off the plain equality path.
        if channels.is_empty()
            || channels
                .iter()
                .any(|channel| channel.is_empty() || channel.contains(['*', '?', '\\']))
        {
            return None;
        }
        channels
            .iter_mut()
            .for_each(|channel| channel.make_ascii_lowercase());
        channels.sort();
        channels.dedup();

        let event_ids = selection
            .get(&Yaml::String("EventID".to_string()))
            .and_then(event_id_strings);

        Some(LogSourceGate {
            channels,
            event_ids,
        })
    }
}

/// The EventID values as the EventID leaves compare them, or None if any value is not an
/// integer or a digit string.
fn event_id_strings(value: &Yaml) -> Option<Vec<String>> {
    let one = |value: &Yaml| match value {
        Yaml::Integer(id) => Some(id.to_string()),
        Yaml::String(id) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) => {
            Some(id.clone())
        }
        _ => None,
    };
    let mut ids = match value {
        Yaml::Array(values) => values.iter().map(one).collect::<Option<Vec<_>>>()?,
        other => vec![one(other)?],
    };
    if ids.is_empty() {
        return None;
    }
    ids.sort();
    ids.dedup();
    Some(ids)
}

/// Returns the selection name if the condition is `<name> and <rest>` and everything in
/// `<rest>` is ANDed with `<name>`: no `or` outside parentheses and no aggregation pipe. The
/// condition parser matches operators case-sensitively and binds `and` tighter than `or`, so
/// then a record `<name>` rejects can never match the rule.
fn gated_selection_name(condition: &str) -> Option<&str> {
    let condition = condition.trim();
    if condition.contains('|') {
        return None;
    }
    let (name, rest) = condition.split_once(char::is_whitespace)?;
    if name.is_empty()
        || matches!(name, "and" | "or" | "not")
        || !name.chars().all(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    let rest = rest.trim_start().strip_prefix("and")?;
    if !rest.starts_with(char::is_whitespace) && !rest.starts_with('(') {
        return None;
    }
    let mut depth = 0i32;
    let mut word = String::new();
    for c in rest.chars().chain(std::iter::once(' ')) {
        if c == '(' || c == ')' || c.is_whitespace() {
            if depth == 0 && word == "or" {
                return None;
            }
            word.clear();
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
        } else {
            word.push(c);
        }
    }
    if depth != 0 {
        return None;
    }
    Some(name)
}

#[derive(Default)]
struct ChannelRecords {
    all: Vec<usize>,
    by_event_id: HashMap<String, Vec<usize>>,
}

/// One batch's record indices grouped by ASCII-lowercased Channel, then by EventID. A record
/// without a Channel is in no group; one without an EventID only in its channel's full list.
pub struct BatchIndex {
    by_channel: HashMap<String, ChannelRecords>,
}

impl BatchIndex {
    pub fn new(records: &[EvtxRecordInfo]) -> BatchIndex {
        let mut by_channel: HashMap<String, ChannelRecords> = HashMap::new();
        for (i, record) in records.iter().enumerate() {
            let Some(channel) = record.get_value("Channel") else {
                continue;
            };
            let group = by_channel.entry(channel.to_ascii_lowercase()).or_default();
            group.all.push(i);
            if let Some(event_id) = record.get_value("EventID") {
                group
                    .by_event_id
                    .entry(event_id.clone())
                    .or_default()
                    .push(i);
            }
        }
        BatchIndex { by_channel }
    }

    /// The indices, ascending, of the records the gate admits. The lists merged here are
    /// disjoint (distinct channels, distinct EventIDs), so the result has no duplicates.
    pub fn candidates(&self, gate: &LogSourceGate) -> Vec<usize> {
        let mut out = vec![];
        let mut lists = 0;
        for channel in &gate.channels {
            let Some(group) = self.by_channel.get(channel) else {
                continue;
            };
            match &gate.event_ids {
                None => {
                    out.extend_from_slice(&group.all);
                    lists += 1;
                }
                Some(event_ids) => {
                    for event_id in event_ids {
                        if let Some(list) = group.by_event_id.get(event_id) {
                            out.extend_from_slice(list);
                            lists += 1;
                        }
                    }
                }
            }
        }
        if lists > 1 {
            out.sort_unstable();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use yaml_rust2::YamlLoader;

    fn gate(rule: &str) -> Option<LogSourceGate> {
        LogSourceGate::from_rule(&YamlLoader::load_from_str(rule).unwrap()[0])
    }

    fn record(channel: Option<&str>, event_id: Option<&str>) -> EvtxRecordInfo {
        let mut key_to_value = HashMap::new();
        if let Some(channel) = channel {
            key_to_value.insert("Channel".to_string(), channel.to_string());
        }
        if let Some(event_id) = event_id {
            key_to_value.insert("EventID".to_string(), event_id.to_string());
        }
        EvtxRecordInfo {
            evtx_filepath: String::new(),
            record: Value::Null,
            data_string: String::new(),
            key_to_value,
            recovered_record: false,
        }
    }

    #[test]
    fn selection_name_requires_a_leading_and() {
        assert_eq!(gated_selection_name("ls and sel"), Some("ls"));
        assert_eq!(gated_selection_name("ls and (sel or filter)"), Some("ls"));
        assert_eq!(gated_selection_name("ls and(sel)"), Some("ls"));
        assert_eq!(gated_selection_name("ls and not filter"), Some("ls"));
        assert_eq!(gated_selection_name("ls and 1 of sel*"), Some("ls"));
        assert_eq!(gated_selection_name("ls"), None);
        assert_eq!(gated_selection_name("ls or sel"), None);
        assert_eq!(gated_selection_name("ls and sel or other"), None);
        assert_eq!(gated_selection_name("ls AND sel"), None);
        assert_eq!(gated_selection_name("not ls and sel"), None);
        assert_eq!(gated_selection_name("ls and sel | count() > 5"), None);
        assert_eq!(gated_selection_name("ls and (sel"), None);
        assert_eq!(gated_selection_name("ls and sel)"), None);
        assert_eq!(gated_selection_name("ls andsel"), None);
        assert_eq!(gated_selection_name("1 of sel* and ls"), None);
    }

    #[test]
    fn gate_from_channel_and_event_ids() {
        let rule = r#"
detection:
    ls:
        Channel: Security
        EventID: [4688, '4689', 4688]
    sel:
        CommandLine|contains: x
    condition: ls and sel
"#;
        assert_eq!(
            gate(rule),
            Some(LogSourceGate {
                channels: vec!["security".to_string()],
                event_ids: Some(vec!["4688".to_string(), "4689".to_string()]),
            })
        );
    }

    #[test]
    fn gate_without_usable_event_ids_keeps_the_channel() {
        let rule = r#"
detection:
    ls:
        Channel: [Microsoft-Windows-Sysmon/Operational, Security]
        EventID: [1, 'x']
    sel:
        Image: y
    condition: ls and sel
"#;
        assert_eq!(
            gate(rule),
            Some(LogSourceGate {
                channels: vec![
                    "microsoft-windows-sysmon/operational".to_string(),
                    "security".to_string(),
                ],
                event_ids: None,
            })
        );
    }

    #[test]
    fn no_gate_for_other_rule_shapes() {
        // (`ls` selection body, condition)
        let cases = [
            ("Channel: Microsoft-*", "ls and sel"),
            ("Channel|contains: Security", "ls and sel"),
            (r"Channel: 'Sec\urity'", "ls and sel"),
            ("- Channel: Security", "ls and sel"),
            ("EventID: 1", "ls and sel"),
            ("Channel: Security", "ls or sel"),
            ("Channel: Security", "[ls and sel]"),
        ];
        for (log_source, condition) in cases {
            let rule = format!(
                r#"
detection:
    ls:
        {log_source}
    sel:
        A: b
    condition: {condition}
"#
            );
            assert_eq!(gate(&rule), None, "{rule}");
        }
        assert_eq!(
            gate("correlation:\n    type: event_count\n    rules: [a]\n"),
            None
        );
    }

    #[test]
    fn candidates_follow_the_leaf_comparisons() {
        let records = vec![
            record(Some("Security"), Some("4688")),
            record(Some("SECURITY"), Some("4624")),
            record(Some("System"), Some("4688")),
            record(Some("security"), None),
            record(None, Some("4688")),
            record(Some("Security"), Some("04688")),
            record(Some("Security"), Some("4688")),
        ];
        let index = BatchIndex::new(&records);
        let security = |event_ids: Option<Vec<&str>>| LogSourceGate {
            channels: vec!["security".to_string()],
            event_ids: event_ids.map(|ids| ids.into_iter().map(str::to_string).collect()),
        };
        assert_eq!(index.candidates(&security(None)), vec![0, 1, 3, 5, 6]);
        assert_eq!(index.candidates(&security(Some(vec!["4688"]))), vec![0, 6]);
        assert_eq!(
            index.candidates(&security(Some(vec!["4624", "4688"]))),
            vec![0, 1, 6]
        );
        assert!(index.candidates(&security(Some(vec!["1"]))).is_empty());
        let both = LogSourceGate {
            channels: vec!["security".to_string(), "system".to_string()],
            event_ids: Some(vec!["4688".to_string()]),
        };
        assert_eq!(index.candidates(&both), vec![0, 2, 6]);
    }
}
