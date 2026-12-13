//! Running a request through a rule set.
//!
//! A transaction is fed the request in the order a proxy learns it, and each
//! `process_*` call runs the rules for that phase. Evaluation stops at the
//! first disruptive action, as SecLang specifies.

use std::borrow::Cow;

use crate::action::{Ctl, RuleEngineMode, SetVarOp, Transformation};
use crate::collections::{BodyError, CompiledTarget, OwnedValue, Variables};
use crate::engine::{ChainLink, CompiledRule, Disruptive, RuleSet, SetVarSpec};
use crate::matcher::CompiledOperator;
use crate::{Phase, Verdict};

/// Whether the engine blocks or only records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineMode {
    /// Disruptive actions take effect.
    #[default]
    Blocking,
    /// Rules are evaluated and logged, but nothing is interrupted. Useful for
    /// tuning, and not a security control.
    DetectionOnly,
}

/// One rule that matched.
#[derive(Debug, Clone)]
pub struct RuleMatch {
    /// Whether the rule would appear in the audit log. A `nolog` rule still
    /// matched and still scored; it just does not log.
    pub logged: bool,
    /// The rule's id.
    pub id: Option<u32>,
    /// The expanded `msg:`.
    pub message: String,
    /// The expanded `logdata:`.
    pub data: String,
    /// The rule's tags.
    pub tags: Vec<String>,
    /// The name of the variable that matched, as `MATCHED_VAR_NAME` reports.
    pub matched_name: String,
}

/// The most arguments a request may hold: query arguments, and the values its
/// body yields (form fields, JSON leaves, XML text and attributes). ModSecurity's
/// `SecArgumentsLimit` default.
pub const MAX_ARGUMENTS: usize = 1000;

/// An in-flight transaction.
pub struct Transaction<'r> {
    rules: &'r RuleSet,
    mode: EngineMode,
    /// Transaction variables, public so an embedder can seed `TX` the way
    /// `crs-setup.conf` does.
    pub vars: Variables,
    verdict: Verdict,
    matches: Vec<RuleMatch>,
    body_error: Option<BodyError>,
    completed: Option<Phase>,
    /// Rules switched off for this transaction by `ctl:ruleRemoveById`.
    removed_ids: std::collections::HashSet<u32>,
    /// Rules switched off by `ctl:ruleRemoveByTag`.
    removed_tags: std::collections::HashSet<String>,
    /// Targets removed from specific rules by `ctl:ruleRemoveTargetById`.
    removed_targets: Vec<(RuleSelector, String)>,
    /// Set by `ctl:ruleEngine=Off`, which stops further evaluation.
    engine_off: bool,
    /// Set by `ctl:forceRequestBodyVariable`, which populates `REQUEST_BODY`
    /// for a body the engine would otherwise only expose through a parsed
    /// collection.
    force_request_body_variable: bool,
}

/// One operator evaluation: what to inspect, how to prepare it, and what to
/// test it with.
struct Step<'a> {
    targets: &'a [CompiledTarget],
    operator: &'a CompiledOperator,
    negated: bool,
    transformations: &'a [Transformation],
    capture: bool,
    multi_match: bool,
    /// Targets removed by `ctl:ruleRemoveTarget*`.
    excluded: &'a [String],
}

/// How a `ctl:ruleRemoveTarget*` names the rules it applies to.
#[derive(Debug, Clone)]
enum RuleSelector {
    Id(String),
    Tag(String),
}

impl<'r> Transaction<'r> {
    /// Start a transaction against a rule set.
    pub fn new(rules: &'r RuleSet, mode: EngineMode) -> Self {
        Transaction {
            rules,
            mode,
            vars: Variables::default(),
            verdict: Verdict::Allow,
            matches: Vec::new(),
            body_error: None,
            completed: None,
            removed_ids: Default::default(),
            removed_tags: Default::default(),
            removed_targets: Vec::new(),
            engine_off: false,
            force_request_body_variable: false,
        }
    }

    /// Seed a `TX` variable, as `crs-setup.conf` does with paranoia levels and
    /// anomaly thresholds.
    ///
    /// This matters more than it looks: CRS gates whole rule files on
    /// `TX:DETECTION_PARANOIA_LEVEL`, and an unset variable reads as 0, which
    /// would skip them all.
    pub fn set_tx(&mut self, name: &str, value: impl Into<Vec<u8>>) {
        self.vars.tx_set(name, value.into());
    }

    /// Record the connection's remote address.
    pub fn set_remote_addr(&mut self, addr: impl Into<Vec<u8>>) {
        self.vars.remote_addr = addr.into();
    }

    /// Record the request line and derive the URI variables from it.
    pub fn process_uri(&mut self, method: &str, uri: &str, protocol: &str) {
        self.vars.request_method = method.as_bytes().to_vec();
        self.vars.request_uri = uri.as_bytes().to_vec();
        self.vars.request_uri_raw = uri.as_bytes().to_vec();
        self.vars.request_protocol = protocol.as_bytes().to_vec();
        self.vars.request_line = format!("{method} {uri} {protocol}").into_bytes();

        let (path, query) = match uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (uri, None),
        };
        self.vars.request_filename = path.as_bytes().to_vec();
        self.vars.request_basename = path.rsplit('/').next().unwrap_or(path).as_bytes().to_vec();
        if let Some(query) = query {
            self.vars.query_string = query.as_bytes().to_vec();
            for (name, value) in parse_urlencoded(query.as_bytes()) {
                self.vars.args_get.push(name, value);
            }
            if self.vars.args_get.len() > MAX_ARGUMENTS {
                self.vars.args_get.truncate(MAX_ARGUMENTS);
                self.exceed_argument_limit();
            }
        }
    }

    /// Record that the request holds more arguments than [`MAX_ARGUMENTS`].
    fn exceed_argument_limit(&mut self) {
        self.body_error.get_or_insert(BodyError::Malformed(format!(
            "the request holds more than {MAX_ARGUMENTS} arguments"
        )));
    }

    /// Add a request header. Call before [`Self::process_request_headers`].
    pub fn add_request_header(&mut self, name: &str, value: &str) {
        if name.eq_ignore_ascii_case("cookie") {
            for (cookie, cvalue) in parse_cookies(value.as_bytes()) {
                self.vars.request_cookies.push(cookie, cvalue);
            }
        }
        self.vars.request_headers.push(name, value.as_bytes());
    }

    /// Run phase 1.
    ///
    /// The body processor is chosen here, from `Content-Type`, because phase-1
    /// rules inspect `REQBODY_PROCESSOR` to decide how the body should be
    /// handled. CRS rule 901340 is exactly that: it forces `REQUEST_BODY` only
    /// when the processor is not one it recognises.
    pub fn process_request_headers(&mut self) -> Verdict {
        if self.vars.reqbody_processor.is_empty() {
            let ct = self
                .vars
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
                .unwrap_or_default();
            self.vars.reqbody_processor = processor_for(&ct).as_bytes().to_vec();
        }
        self.run_phase(Phase::RequestHeaders)
    }

    /// Supply the request body.
    ///
    /// `content_type` is a fallback for embedders that did not add the header;
    /// the header wins when both are present, since that is what the rules saw
    /// in phase 1.
    ///
    /// `REQUEST_BODY` is populated only for a urlencoded body, or when
    /// `ctl:forceRequestBodyVariable` asked for it. This is not a detail: rules
    /// that target `REQUEST_BODY` would otherwise match raw XML or JSON that
    /// the request never meant as form data, and 16 stages of the CRS
    /// regression suite exist to catch exactly that false positive.
    ///
    /// A body in a format with no parser sets a body error, which SecLang
    /// exposes as `REQBODY_ERROR`. That is deliberate: an XML payload must be
    /// refused rather than inspected against an empty collection.
    pub fn set_request_body(&mut self, body: &[u8], content_type: Option<&str>) {
        if self.vars.reqbody_processor.is_empty() {
            let derived = processor_for(content_type.unwrap_or(""));
            self.vars.reqbody_processor = derived.as_bytes().to_vec();
        }
        let processor = String::from_utf8_lossy(&self.vars.reqbody_processor).into_owned();

        match processor.as_str() {
            "URLENCODED" => {
                self.vars.request_body = body.to_vec();
                for (name, value) in parse_urlencoded(body) {
                    self.vars.args_post.push(name, value);
                }
            }
            "MULTIPART" => {
                let header_ct = self
                    .vars
                    .request_headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .map(|(_, value)| String::from_utf8_lossy(value).into_owned());
                let ct = header_ct
                    .as_deref()
                    .or(content_type)
                    .unwrap_or_default()
                    .to_string();
                match crate::multipart::boundary_of(&ct) {
                    None => {
                        self.body_error = Some(BodyError::Malformed(
                            "multipart Content-Type has no boundary".to_string(),
                        ))
                    }
                    Some(boundary) => match crate::multipart::parse(body, &boundary) {
                        Ok(parsed) => self.absorb_multipart(parsed),
                        Err(detail) => self.body_error = Some(BodyError::Malformed(detail)),
                    },
                }
            }
            "XML" => match crate::xml::parse(body) {
                Ok(values) => {
                    for (name, value) in values.elements {
                        self.vars.xml_elements.push(name, value);
                    }
                    for (name, value) in values.attributes {
                        self.vars.xml_attributes.push(name, value);
                    }
                }
                Err(detail) => self.body_error = Some(BodyError::Malformed(detail)),
            },
            "JSON" => match crate::json::flatten(body) {
                Ok(pairs) => {
                    for (name, value) in pairs {
                        self.vars.args_post.push(name, value);
                    }
                }
                Err(detail) => self.body_error = Some(BodyError::Malformed(detail)),
            },
            // No recognised processor. The raw bytes are only exposed if a rule
            // asked for them, which is what CRS rule 901340 does.
            _ => {}
        }

        // Inspection costs every rule once per value, so the values a body
        // yields are bounded, as ModSecurity's SecArgumentsLimit bounds them;
        // a body past the bound is an error rather than inspected in part.
        let mut room = MAX_ARGUMENTS.saturating_sub(self.vars.args_get.len());
        let mut exceeded = false;
        for values in [
            &mut self.vars.args_post,
            &mut self.vars.xml_elements,
            &mut self.vars.xml_attributes,
        ] {
            exceeded |= values.len() > room;
            values.truncate(room);
            room -= values.len();
        }
        if exceeded {
            self.exceed_argument_limit();
        }

        if self.force_request_body_variable && self.vars.request_body.is_empty() {
            self.vars.request_body = body.to_vec();
        }

        if self.body_error.is_some() {
            self.vars.tx_set("reqbody_error", b"1".to_vec());
        }
    }

    /// Distribute multipart parts across the collections SecLang exposes.
    fn absorb_multipart(&mut self, parsed: crate::multipart::Multipart) {
        for part in parsed.parts {
            for (name, line) in &part.header_lines {
                self.vars
                    .multipart_part_headers
                    .push(name.clone(), line.clone());
            }
            let field = part.name.clone().unwrap_or_default();
            match &part.filename {
                // A file part contributes its *filename* to FILES, keyed by
                // the form field. That is what rule 920120 inspects when it
                // looks for a filename crafted to bypass a lenient parser.
                Some(filename) => {
                    self.vars
                        .files
                        .push(field.clone(), filename.as_bytes().to_vec());
                    self.vars.files_content_size += part.content.len();
                }
                // A plain field behaves like a urlencoded argument.
                None => self.vars.args_post.push(field, part.content.clone()),
            }
        }
    }

    /// Whether a body could not be parsed, and why.
    pub fn body_error(&self) -> Option<&BodyError> {
        self.body_error.as_ref()
    }

    /// Run phase 2.
    pub fn process_request_body(&mut self) -> Verdict {
        self.run_phase(Phase::RequestBody)
    }

    /// Record the response status.
    pub fn set_response_status(&mut self, status: u16) {
        self.vars.response_status = status.to_string().into_bytes();
    }

    /// Add a response header.
    pub fn add_response_header(&mut self, name: &str, value: &str) {
        self.vars.response_headers.push(name, value.as_bytes());
    }

    /// Run phase 3.
    pub fn process_response_headers(&mut self) -> Verdict {
        self.run_phase(Phase::ResponseHeaders)
    }

    /// Supply the response body.
    pub fn set_response_body(&mut self, body: &[u8]) {
        self.vars.response_body = body.to_vec();
    }

    /// Run phase 4.
    pub fn process_response_body(&mut self) -> Verdict {
        self.run_phase(Phase::ResponseBody)
    }

    /// Run phase 5.
    pub fn process_logging(&mut self) -> Verdict {
        self.run_phase(Phase::Logging)
    }

    /// The verdict so far.
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// Every rule that matched, in order.
    pub fn matches(&self) -> &[RuleMatch] {
        &self.matches
    }

    /// The ids of every rule that matched.
    pub fn matched_ids(&self) -> Vec<u32> {
        self.matches.iter().filter_map(|m| m.id).collect()
    }

    /// The last phase that ran to completion.
    pub fn last_completed_phase(&self) -> Option<Phase> {
        self.completed
    }

    /// Read an anomaly score out of `TX`.
    pub fn anomaly_score(&self, name: &str) -> i64 {
        self.vars.tx_number(name)
    }

    fn run_phase(&mut self, phase: Phase) -> Verdict {
        // A disruptive verdict stops later phases, except phase 5 (logging),
        // which runs on every transaction so a blocked transaction is still
        // logged and its correlation rules run, matching ModSecurity.
        if self.verdict != Verdict::Allow && phase != Phase::Logging {
            return self.verdict.clone();
        }

        let mut index = 0usize;
        while index < self.rules.entry_count() {
            let Some(rule) = self.rules.rule_at(index) else {
                index += 1;
                continue;
            };
            if rule.phase != phase {
                index += 1;
                continue;
            }
            if self.engine_off || self.is_removed(rule) {
                index += 1;
                continue;
            }

            if !self.evaluate(rule) {
                index += 1;
                continue;
            }

            self.record_match(rule);
            // A chain starter's setvars ran when the starter matched.
            if rule.chain.is_empty() {
                self.apply_setvars(&rule.setvars);
            }
            self.apply_ctl(rule);

            if let Some(marker) = &rule.skip_after {
                if let Some(position) = self.rules.marker_position(marker) {
                    index = position + 1;
                    continue;
                }
            }

            match rule.disruptive {
                Some(Disruptive::Deny)
                | Some(Disruptive::Block)
                | Some(Disruptive::Drop)
                | Some(Disruptive::Redirect) => {
                    // Phase 5 cannot intercept: a disruptive action there never
                    // changes the verdict, so logging preserves an earlier block.
                    if self.mode == EngineMode::Blocking && phase != Phase::Logging {
                        self.verdict = Verdict::Deny {
                            status: rule.status.unwrap_or(403),
                            rule_id: rule.id.unwrap_or(0),
                        };
                        return self.verdict.clone();
                    }
                }
                Some(Disruptive::Pass) | None => {}
            }

            index += 1;
        }

        self.completed = Some(phase);
        self.verdict.clone()
    }

    /// Whether a `ctl:` action has switched this rule off for the transaction.
    fn is_removed(&self, rule: &CompiledRule) -> bool {
        if let Some(id) = rule.id {
            if self.removed_ids.contains(&id) {
                return true;
            }
        }
        rule.tags.iter().any(|t| self.removed_tags.contains(t))
    }

    fn apply_ctl(&mut self, rule: &CompiledRule) {
        for ctl in &rule.ctl {
            match ctl {
                Ctl::RuleEngine(mode) => match mode {
                    // DetectionOnly and Off differ for a real engine; here both
                    // stop disruption, and Off also stops evaluation.
                    RuleEngineMode::Off => self.engine_off = true,
                    RuleEngineMode::DetectionOnly => self.mode = EngineMode::DetectionOnly,
                    RuleEngineMode::On => self.mode = EngineMode::Blocking,
                },
                Ctl::RuleRemoveById(spec) => {
                    for id in parse_id_range(spec) {
                        self.removed_ids.insert(id);
                    }
                }
                Ctl::RuleRemoveByTag(tag) => {
                    self.removed_tags.insert(tag.clone());
                }
                Ctl::RuleRemoveTargetById { rule, target } => self
                    .removed_targets
                    .push((RuleSelector::Id(rule.clone()), target.clone())),
                Ctl::RuleRemoveTargetByTag { tag, target } => self
                    .removed_targets
                    .push((RuleSelector::Tag(tag.clone()), target.clone())),
                // Audit logging is not implemented, so this changes nothing.
                Ctl::AuditEngine(_) => {}
                Ctl::ForceRequestBodyVariable(on) => self.force_request_body_variable = *on,
                Ctl::RequestBodyProcessor(name) => {
                    self.vars.reqbody_processor = name.to_ascii_uppercase().into_bytes();
                }
            }
        }
    }

    /// Targets this rule must not inspect, per `ctl:ruleRemoveTarget*`.
    fn removed_targets_for(&self, rule: &CompiledRule) -> Vec<String> {
        self.removed_targets
            .iter()
            .filter(|(selector, _)| match selector {
                RuleSelector::Id(id) => {
                    rule.id.is_some_and(|rid| parse_id_range(id).contains(&rid))
                }
                RuleSelector::Tag(tag) => rule.tags.contains(tag),
            })
            .map(|(_, target)| target.clone())
            .collect()
    }

    /// Evaluate a rule, including every link of its chain.
    fn evaluate(&mut self, rule: &CompiledRule) -> bool {
        // A rule with no operator (SecAction) always matches.
        let Some(operator) = &rule.operator else {
            // A SecAction matches; when it starts a chain, its links decide.
            if !rule.chain.is_empty() {
                self.apply_setvars(&rule.setvars);
                for link in &rule.chain {
                    if !self.evaluate_link(link) {
                        return false;
                    }
                }
            }
            return true;
        };

        let excluded = self.removed_targets_for(rule);
        let Some(hit) = self.evaluate_step(Step {
            targets: &rule.targets,
            operator,
            negated: rule.negated,
            transformations: &rule.transformations,
            capture: rule.capture,
            multi_match: rule.multi_match,
            excluded: &excluded,
        }) else {
            return false;
        };

        self.vars.matched_var = hit.value.clone();
        self.vars.matched_var_name = hit.name.clone().into_bytes();
        self.vars.matched_vars.push(hit.name, hit.value);

        // As in ModSecurity, each rule of a chain runs its setvars when it
        // matches, so a link can read what the starter set (CRS 920420, 920440
        // and 920480 set a TX variable in the starter and test it in the link).
        // They stay set when a later link does not match.
        if !rule.chain.is_empty() {
            self.apply_setvars(&rule.setvars);
        }
        for link in &rule.chain {
            if !self.evaluate_link(link) {
                return false;
            }
        }
        true
    }

    fn evaluate_link(&mut self, link: &ChainLink) -> bool {
        let Some(operator) = &link.operator else {
            self.apply_setvars(&link.setvars);
            return true;
        };
        let Some(hit) = self.evaluate_step(Step {
            targets: &link.targets,
            operator,
            negated: link.negated,
            transformations: &link.transformations,
            capture: link.capture,
            multi_match: false,
            excluded: &[],
        }) else {
            return false;
        };
        self.vars.matched_var = hit.value.clone();
        self.vars.matched_var_name = hit.name.clone().into_bytes();
        self.apply_setvars(&link.setvars);
        true
    }

    /// Apply transformations to each target value and test the operator.
    ///
    /// Returns the first value that satisfied the operator, which is what
    /// `MATCHED_VAR` reports.
    fn evaluate_step(&mut self, step: Step<'_>) -> Option<OwnedValue> {
        let Step {
            targets,
            operator,
            negated,
            transformations,
            capture,
            multi_match,
            excluded,
        } = step;
        let mut values = self.vars.resolve(targets);
        if !excluded.is_empty() {
            values.retain(|v| !excluded.iter().any(|ex| v.name.eq_ignore_ascii_case(ex)));
        }
        let mut captures: Option<Vec<Vec<u8>>> = None;
        let mut hit: Option<OwnedValue> = None;

        for value in values {
            // The candidates to test, borrowing the resolved value where no copy
            // is needed. Without transformations that is the value itself, tested
            // in place. `multiMatch` also tests the value before and after each
            // transformation, so a payload detectable at an intermediate decoding
            // stage is still caught; without it only the fully transformed value
            // is tested.
            let candidates: Vec<Cow<[u8]>> = if multi_match {
                let mut cs: Vec<Cow<[u8]>> = Vec::with_capacity(transformations.len() + 1);
                let mut current: Cow<[u8]> = Cow::Borrowed(&value.value);
                cs.push(current.clone());
                for t in transformations {
                    current = Cow::Owned(t.apply(&current).into_owned());
                    cs.push(current.clone());
                }
                cs
            } else {
                let mut current: Cow<[u8]> = Cow::Borrowed(&value.value);
                for t in transformations {
                    // A transformation that changes nothing (e.g. `t:none`, or
                    // `t:lowercase` on already-lowercase input) returns a borrow;
                    // only an actual change costs an allocation.
                    if let Cow::Owned(changed) = t.apply(&current) {
                        current = Cow::Owned(changed);
                    }
                }
                vec![current]
            };

            for candidate in candidates {
                let result = operator.evaluate(&candidate, &self.vars, capture);
                if result.matched != negated {
                    if capture && !result.captures.is_empty() {
                        captures = Some(result.captures);
                    }
                    hit = Some(OwnedValue {
                        name: value.name.to_string(),
                        value: candidate.into_owned(),
                    });
                    break;
                }
            }
            if hit.is_some() {
                break;
            }
        }

        // Captures land in TX:0 through TX:9, as SecLang exposes them.
        if let Some(groups) = captures {
            for (i, group) in groups.iter().take(10).enumerate() {
                self.vars.tx_set(&i.to_string(), group.clone());
            }
        }
        hit
    }

    fn apply_setvars(&mut self, setvars: &[SetVarSpec]) {
        for spec in setvars {
            let name_bytes = spec.name.expand(&self.vars).into_owned();
            let Ok(name) = String::from_utf8(name_bytes) else {
                continue;
            };
            // `setvar` names are written `tx.foo`; the collection prefix is
            // not part of the variable name.
            let name = name
                .strip_prefix("tx.")
                .or_else(|| name.strip_prefix("TX."))
                .unwrap_or(&name)
                .to_string();

            match spec.op {
                SetVarOp::Delete => self.vars.tx_remove(&name),
                SetVarOp::Set => {
                    let value = match &spec.value {
                        Some(t) => t.expand(&self.vars).into_owned(),
                        None => b"1".to_vec(),
                    };
                    self.vars.tx_set(&name, value);
                }
                SetVarOp::Add | SetVarOp::Subtract => {
                    let operand = spec
                        .value
                        .as_ref()
                        .map(|t| t.expand(&self.vars).into_owned())
                        .unwrap_or_else(|| b"1".to_vec());
                    let delta = std::str::from_utf8(&operand)
                        .ok()
                        .and_then(|s| s.trim().parse::<i64>().ok())
                        .unwrap_or(0);
                    let current = self.vars.tx_number(&name);
                    let updated = match spec.op {
                        SetVarOp::Add => current.saturating_add(delta),
                        _ => current.saturating_sub(delta),
                    };
                    self.vars.tx_set(&name, updated.to_string().into_bytes());
                }
            }
        }
    }

    fn record_match(&mut self, rule: &CompiledRule) {
        let expand = |t: &Option<crate::macros::Template>| -> String {
            t.as_ref()
                .map(|t| String::from_utf8_lossy(&t.expand(&self.vars)).into_owned())
                .unwrap_or_default()
        };
        self.matches.push(RuleMatch {
            logged: !rule.nolog,
            id: rule.id,
            message: expand(&rule.msg),
            data: expand(&rule.logdata),
            tags: rule.tags.clone(),
            matched_name: String::from_utf8_lossy(&self.vars.matched_var_name).into_owned(),
        });
    }
}

/// Which body processor a `Content-Type` selects, using the names SecLang
/// exposes through `REQBODY_PROCESSOR`. An unrecognised type selects none.
fn processor_for(content_type: &str) -> &'static str {
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "application/x-www-form-urlencoded" => "URLENCODED",
        "multipart/form-data" => "MULTIPART",
        "text/xml" | "application/xml" | "application/soap+xml" => "XML",
        "application/json" => "JSON",
        _ => "",
    }
}

/// Parse a `ctl:ruleRemoveById` operand, which is an id or an inclusive
/// `start-end` range.
fn parse_id_range(spec: &str) -> Vec<u32> {
    let spec = spec.trim();
    match spec.split_once('-') {
        Some((lo, hi)) => match (lo.trim().parse::<u32>(), hi.trim().parse::<u32>()) {
            (Ok(lo), Ok(hi)) if lo <= hi && hi - lo < 100_000 => (lo..=hi).collect(),
            _ => Vec::new(),
        },
        None => spec.parse::<u32>().map(|id| vec![id]).unwrap_or_default(),
    }
}

/// Split an `application/x-www-form-urlencoded` payload into pairs, decoding
/// percent escapes and `+`.
fn parse_urlencoded(input: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for pair in input.split(|b| *b == b'&' || *b == b';') {
        if pair.is_empty() {
            continue;
        }
        let (raw_name, raw_value) = match pair.iter().position(|b| *b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &[][..]),
        };
        let name = Transformation::UrlDecodeUni.apply(raw_name).into_owned();
        let value = Transformation::UrlDecodeUni.apply(raw_value).into_owned();
        out.push((String::from_utf8_lossy(&name).into_owned(), value));
    }
    out
}

/// Split a `Cookie` header into pairs.
fn parse_cookies(input: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for pair in input.split(|b| *b == b';') {
        let pair = trim_ascii(pair);
        if pair.is_empty() {
            continue;
        }
        let (name, value) = match pair.iter().position(|b| *b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &[][..]),
        };
        out.push((
            String::from_utf8_lossy(trim_ascii(name)).into_owned(),
            trim_ascii(value).to_vec(),
        ));
    }
    out
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = bytes {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::matcher::NoDataLoader;
    use crate::parse;

    /// Build a rule set from SecLang source.
    fn rules(source: &str) -> RuleSet {
        let directives = parse(source, "test.conf").expect("must parse");
        RuleSet::compile(&directives, &NoDataLoader).expect("must compile")
    }

    fn get<'r>(rules: &'r RuleSet, uri: &str) -> Transaction<'r> {
        let mut tx = Transaction::new(rules, EngineMode::Blocking);
        tx.process_uri("GET", uri, "HTTP/1.1");
        tx
    }

    #[test]
    fn a_matching_rule_denies() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:1,deny,status:403""#);
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(
            tx.process_request_headers(),
            Verdict::Deny {
                status: 403,
                rule_id: 1
            }
        );
    }

    #[test]
    fn a_non_matching_rule_allows() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?q=benign");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
    }

    #[test]
    fn detection_only_mode_records_without_denying() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:1,deny,msg:'hit'""#);
        let mut tx = Transaction::new(&rs, EngineMode::DetectionOnly);
        tx.process_uri("GET", "/?q=attack", "HTTP/1.1");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert_eq!(tx.matches().len(), 1);
    }

    #[test]
    fn query_arguments_are_url_decoded() {
        let rs = rules(r#"SecRule ARGS "@rx <script>" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?q=%3Cscript%3E");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn transformations_run_in_order_before_the_operator() {
        let rs = rules(
            r#"SecRule ARGS "@rx <script>" "id:1,phase:1,deny,t:none,t:htmlEntityDecode,t:lowercase""#,
        );
        let mut tx = get(&rs, "/?q=%26lt%3BSCRIPT%26gt%3B");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_negated_operator_inverts_the_test() {
        let rs = rules(r#"SecRule REQUEST_METHOD "!@within GET HEAD" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);

        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("DELETE", "/", "HTTP/1.1");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn setvar_accumulates_an_anomaly_score() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.critical_score=5'"
SecRule ARGS "@rx attack" "id:2,phase:1,pass,setvar:'tx.anomaly_score=+%{tx.critical_score}'"
SecRule ARGS "@rx attack" "id:3,phase:1,pass,setvar:'tx.anomaly_score=+%{tx.critical_score}'"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        tx.process_request_headers();
        assert_eq!(tx.anomaly_score("anomaly_score"), 10);
    }

    #[test]
    fn anomaly_scoring_then_blocking_works_end_to_end() {
        // The shape CRS uses: rules add score, a final rule denies on it.
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.threshold=5'"
SecRule ARGS "@rx attack" "id:2,phase:1,pass,setvar:'tx.score=+5'"
SecRule TX:SCORE "@ge %{tx.threshold}" "id:3,phase:1,deny,status:403,msg:'score exceeded'"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert!(matches!(
            tx.process_request_headers(),
            Verdict::Deny { rule_id: 3, .. }
        ));

        let mut clean = get(&rs, "/?q=fine");
        assert_eq!(clean.process_request_headers(), Verdict::Allow);
    }

    #[test]
    fn setvar_subtract_and_delete_work() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.score=10'"
SecAction "id:2,phase:1,pass,nolog,setvar:'tx.score=-3'"
SecAction "id:3,phase:1,pass,nolog,setvar:'tx.gone=1'"
SecAction "id:4,phase:1,pass,nolog,setvar:!tx.gone"
"#,
        );
        let mut tx = get(&rs, "/");
        tx.process_request_headers();
        assert_eq!(tx.anomaly_score("score"), 7);
        assert_eq!(tx.vars.tx_get("gone"), None);
    }

    #[test]
    fn a_chain_requires_every_link_to_match() {
        let rs = rules(
            r#"
SecRule ARGS "@rx attack" "id:1,phase:1,deny,chain"
    SecRule REQUEST_METHOD "@streq POST"
"#,
        );
        // The starter matches but the chained link does not.
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);

        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/?q=attack", "HTTP/1.1");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_body_with_more_arguments_than_the_limit_is_an_error() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:2,deny""#);
        let body_of = |n: usize| {
            (0..n)
                .map(|i| format!("a{i}=1"))
                .collect::<Vec<_>>()
                .join("&")
        };
        let with_body = |body: &str, content_type: &str| {
            let mut tx = Transaction::new(&rs, EngineMode::Blocking);
            tx.process_uri("POST", "/?q=1", "HTTP/1.1");
            tx.set_request_body(body.as_bytes(), Some(content_type));
            tx
        };
        let at = with_body(
            &body_of(MAX_ARGUMENTS - 1),
            "application/x-www-form-urlencoded",
        );
        assert!(at.body_error().is_none());
        let over = with_body(&body_of(MAX_ARGUMENTS), "application/x-www-form-urlencoded");
        assert!(matches!(over.body_error(), Some(BodyError::Malformed(_))));
        assert_eq!(
            over.vars.args_post.len() + over.vars.args_get.len(),
            MAX_ARGUMENTS
        );
        let json = format!(
            "{{{}}}",
            (0..2 * MAX_ARGUMENTS)
                .map(|i| format!("\"k{i}\":1"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(matches!(
            with_body(&json, "application/json").body_error(),
            Some(BodyError::Malformed(_))
        ));
    }

    #[test]
    fn query_arguments_count_against_the_limit() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:2,deny""#);
        let query = |n: usize| {
            (0..n)
                .map(|i| format!("a{i}=1"))
                .collect::<Vec<_>>()
                .join("&")
        };
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", &format!("/?{}", query(MAX_ARGUMENTS)), "HTTP/1.1");
        assert!(tx.body_error().is_none());
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri(
            "GET",
            &format!("/?{}", query(MAX_ARGUMENTS + 1)),
            "HTTP/1.1",
        );
        assert!(matches!(tx.body_error(), Some(BodyError::Malformed(_))));
        assert_eq!(tx.vars.args_get.len(), MAX_ARGUMENTS);
    }

    #[test]
    fn a_bodys_values_share_one_budget() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:2,deny""#);
        let xml = |n: usize| format!("<r>{}</r>", r#"<e a="v">t</e>"#.repeat(n));
        let with_body = |body: &str| {
            let mut tx = Transaction::new(&rs, EngineMode::Blocking);
            tx.process_uri("POST", "/", "HTTP/1.1");
            tx.set_request_body(body.as_bytes(), Some("application/xml"));
            tx
        };
        let at = with_body(&xml(MAX_ARGUMENTS / 2));
        assert!(at.body_error().is_none());
        let over = with_body(&xml(MAX_ARGUMENTS * 3 / 4));
        assert!(matches!(over.body_error(), Some(BodyError::Malformed(_))));
        assert_eq!(
            over.vars.xml_elements.len() + over.vars.xml_attributes.len(),
            MAX_ARGUMENTS
        );
    }

    #[test]
    fn a_secaction_starting_a_chain_sets_its_variables_and_runs_its_links() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.x=1',chain"
    SecRule TX:x "@eq 1" "setvar:'tx.y=1'"
"#,
        );
        let mut tx = get(&rs, "/");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert_eq!(tx.vars.tx_get("x"), Some(&b"1"[..]));
        assert_eq!(tx.vars.tx_get("y"), Some(&b"1"[..]));
    }

    #[test]
    fn a_link_reads_what_the_chain_starter_set() {
        // The shape of CRS 920480: the starter captures the charset into a TX
        // variable, and the link tests that variable.
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.allowed_charsets=|utf-8|'"
SecRule REQUEST_HEADERS:Content-Type "@rx charset\s*=\s*([^;\s]+)" "id:2,phase:1,deny,capture,setvar:'tx.charset=|%{tx.1}|',chain"
    SecRule TX:charset "!@within %{tx.allowed_charsets}" "t:lowercase"
"#,
        );
        let with_type = |content_type: &str| {
            let mut tx = Transaction::new(&rs, EngineMode::Blocking);
            tx.process_uri("POST", "/", "HTTP/1.1");
            tx.add_request_header("Content-Type", content_type);
            tx.process_request_headers()
        };
        assert!(matches!(
            with_type("application/x-www-form-urlencoded; charset=ibm037"),
            Verdict::Deny { rule_id: 2, .. }
        ));
        assert_eq!(
            with_type("application/x-www-form-urlencoded; charset=utf-8"),
            Verdict::Allow
        );
    }

    #[test]
    fn skip_after_jumps_past_a_marker() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,skipAfter:PAST"
SecRule ARGS "@rx attack" "id:2,phase:1,deny"
SecMarker PAST
SecRule ARGS "@rx attack" "id:3,phase:1,pass,setvar:'tx.reached=1'"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        // Rule 2 is skipped, so no denial; rule 3 runs.
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert_eq!(tx.vars.tx_get("reached"), Some(&b"1"[..]));
    }

    #[test]
    fn an_unknown_skip_after_target_is_a_compile_error() {
        let directives = parse(
            r#"SecAction "id:1,phase:1,pass,skipAfter:NOWHERE""#,
            "test.conf",
        )
        .unwrap();
        let err = RuleSet::compile(&directives, &NoDataLoader).unwrap_err();
        assert!(matches!(
            err,
            crate::engine::CompileError::UnknownMarker { .. }
        ));
    }

    #[test]
    fn a_backward_skip_after_is_a_compile_error() {
        // A marker before a rule that skips to it: evaluation would resume just
        // after the marker, re-run the rule, and loop forever. It must be
        // refused at compile time.
        let directives = parse(
            "SecMarker LOOP\nSecAction \"id:1,phase:1,pass,skipAfter:LOOP\"\n",
            "test.conf",
        )
        .unwrap();
        let err = RuleSet::compile(&directives, &NoDataLoader).unwrap_err();
        assert!(matches!(
            err,
            crate::engine::CompileError::BackwardSkip { .. }
        ));
    }

    #[test]
    fn a_forward_skip_after_still_compiles() {
        let directives = parse(
            "SecAction \"id:1,phase:1,pass,skipAfter:AHEAD\"\nSecMarker AHEAD\n",
            "test.conf",
        )
        .unwrap();
        assert!(RuleSet::compile(&directives, &NoDataLoader).is_ok());
    }

    #[test]
    fn an_invalid_selector_regex_is_a_compile_error() {
        // A member selector the regex engine cannot compile would select
        // nothing at request time, turning the rule into a silent bypass. It is
        // refused at compile time instead, exactly as an unsupported XPath is.
        let directives = parse(
            r#"SecRule ARGS:/(?=x)user/ "@rx attack" "id:1,phase:2,deny""#,
            "test.conf",
        )
        .unwrap();
        let err = RuleSet::compile(&directives, &NoDataLoader).unwrap_err();
        assert!(matches!(
            err,
            crate::engine::CompileError::InvalidSelector { .. }
        ));
    }

    #[test]
    fn a_valid_selector_regex_compiles() {
        let directives = parse(
            r#"SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/ "@rx attack" "id:1,phase:2,deny""#,
            "test.conf",
        )
        .unwrap();
        assert!(RuleSet::compile(&directives, &NoDataLoader).is_ok());
    }

    #[test]
    fn a_dangling_chain_is_a_compile_error() {
        let directives = parse(
            r#"SecRule ARGS "@rx x" "id:1,phase:1,deny,chain""#,
            "test.conf",
        )
        .unwrap();
        let err = RuleSet::compile(&directives, &NoDataLoader).unwrap_err();
        assert!(matches!(
            err,
            crate::engine::CompileError::DanglingChain { .. }
        ));
    }

    #[test]
    fn captures_populate_tx_numbered_variables() {
        let rs = rules(
            r#"SecRule ARGS "@rx (\d+)-(\d+)" "id:1,phase:1,pass,capture,setvar:'tx.found=%{tx.1}'""#,
        );
        let mut tx = get(&rs, "/?q=10-20");
        tx.process_request_headers();
        assert_eq!(tx.vars.tx_get("0"), Some(&b"10-20"[..]));
        assert_eq!(tx.vars.tx_get("found"), Some(&b"10"[..]));
    }

    #[test]
    fn matched_var_name_reports_the_variable_that_matched() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:1,pass,msg:'hit'""#);
        let mut tx = get(&rs, "/?safe=ok&danger=attack");
        tx.process_request_headers();
        assert_eq!(tx.matches()[0].matched_name, "ARGS:danger");
    }

    #[test]
    fn logdata_and_msg_expand_macros() {
        let rs = rules(
            r#"SecRule ARGS "@rx (attack)" "id:1,phase:1,pass,capture,msg:'found',logdata:'Matched %{TX.0} in %{MATCHED_VAR_NAME}'""#,
        );
        let mut tx = get(&rs, "/?q=attack");
        tx.process_request_headers();
        assert_eq!(tx.matches()[0].data, "Matched attack in ARGS:q");
    }

    #[test]
    fn target_exclusions_remove_variables_from_inspection() {
        let rs = rules(r#"SecRule ARGS|!ARGS:allowed "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?allowed=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);

        let mut tx = get(&rs, "/?other=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_noop_transformation_in_the_chain_does_not_break_matching() {
        // `t:none` returns its input unchanged; the value still reaches the
        // later `t:lowercase` and the anchored operator matches.
        let rs = rules(r#"SecRule ARGS "@rx ^attack$" "id:1,phase:1,deny,t:none,t:lowercase""#);
        let mut tx = get(&rs, "/?q=ATTACK");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_rule_with_no_transformation_matches_the_raw_value() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?q=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_whole_collection_exclusion_does_not_catch_a_longer_collection() {
        // `!ARGS` excludes the ARGS collection, not every collection whose name
        // starts with "ARGS". A rule inspecting ARGS_GET with that exclusion
        // must still see its members.
        let rs = rules(r#"SecRule ARGS_GET|!ARGS "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?q=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_regex_selector_narrows_a_collection() {
        let rs = rules(r#"SecRule REQUEST_HEADERS:/^X-/ "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", "/", "HTTP/1.1");
        tx.add_request_header("User-Agent", "attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);

        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", "/", "HTTP/1.1");
        tx.add_request_header("X-Custom", "attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn cookies_are_parsed_from_the_cookie_header() {
        let rs = rules(r#"SecRule REQUEST_COOKIES "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", "/", "HTTP/1.1");
        tx.add_request_header("Cookie", "session=abc; tracking=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_count_target_inspects_the_number_of_members() {
        let rs = rules(r#"SecRule &ARGS "@gt 2" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?a=1&b=2");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);

        let mut tx = get(&rs, "/?a=1&b=2&c=3");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn urlencoded_bodies_populate_args() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,phase:2,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.process_request_headers();
        tx.set_request_body(b"q=attack", Some("application/x-www-form-urlencoded"));
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn an_unparseable_body_sets_a_body_error_rather_than_passing() {
        // A body the parser cannot read must not be reported as clean. CRS
        // blocks on REQBODY_ERROR, which is the mechanism SecLang provides.
        let rs = rules(
            r#"SecRule TX:REQBODY_ERROR "@eq 1" "id:1,phase:2,deny,msg:'body could not be parsed'""#,
        );
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/json");
        tx.process_request_headers();
        tx.set_request_body(b"{not valid json", Some("application/json"));
        assert!(tx.body_error().is_some());
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    /// Build a multipart transaction and run it through phase 2.
    fn multipart<'r>(rs: &'r RuleSet, body: &str) -> Transaction<'r> {
        let mut tx = Transaction::new(rs, EngineMode::Blocking);
        tx.process_uri("POST", "/upload", "HTTP/1.1");
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=BOUND");
        tx.process_request_headers();
        tx.set_request_body(body.replace('\n', "\r\n").as_bytes(), None);
        tx
    }

    #[test]
    fn a_multipart_field_is_inspectable_as_an_argument() {
        let rs = rules(r#"SecRule ARGS "@rx payload" "id:1,phase:2,deny""#);
        let mut tx = multipart(
            &rs,
            "--BOUND
Content-Disposition: form-data; name=\"field\"

payload
--BOUND--
",
        );
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn an_uploaded_filename_is_inspectable_through_files() {
        // Rule 920120's real trigger, taken from its own regression test: an
        // `=` inside the filename, which a lenient server may parse
        // differently from the WAF in front of it.
        let rs = rules(r#"SecRule FILES|FILES_NAMES "!@rx ^[^\"';=]*$" "id:1,phase:2,deny""#);
        let mut tx = multipart(
            &rs,
            "--BOUND\nContent-Disposition: form-data; name=\"fileRap\"; filename=\"file=.txt\"\n\nx\n--BOUND--\n",
        );
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));

        let mut clean = multipart(
            &rs,
            "--BOUND\nContent-Disposition: form-data; name=\"f\"; filename=\"report.pdf\"\n\nx\n--BOUND--\n",
        );
        assert_eq!(clean.process_request_body(), Verdict::Allow);
    }

    #[test]
    fn part_headers_are_inspectable_with_their_names_intact() {
        // Rule 922110's shape, transformations included: it matches
        // `^content-type\s*:\s*(.*)$` against a lowercased value, so the
        // header name has to still be in the value.
        let rs = rules(
            r#"SecRule MULTIPART_PART_HEADERS "@rx ^content-type\s*:\s*(.*)$" "id:1,phase:2,deny,t:none,t:lowercase""#,
        );
        let mut tx = multipart(
            &rs,
            "--BOUND\nContent-Disposition: form-data; name=\"f\"\nContent-Type: text/plain\n\nx\n--BOUND--\n",
        );
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_multipart_body_without_a_boundary_fails_closed() {
        let rs = rules(r#"SecRule TX:REQBODY_ERROR "@eq 1" "id:1,phase:2,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "multipart/form-data");
        tx.process_request_headers();
        tx.set_request_body(b"--x\r\n\r\n", None);
        assert!(tx.body_error().is_some());
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn an_unparseable_multipart_body_fails_closed() {
        let rs = rules(r#"SecRule TX:REQBODY_ERROR "@eq 1" "id:1,phase:2,deny""#);
        let mut tx = multipart(
            &rs,
            "there is no boundary in here at all
",
        );
        assert!(tx.body_error().is_some());
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn an_xml_body_is_parsed_into_the_xml_collection() {
        let rs = rules(r#"SecRule XML:/*|XML://@* "@rx payload" "id:1,phase:2,deny""#);
        // Element text.
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/xml");
        tx.process_request_headers();
        tx.set_request_body(br#"<x><a>payload</a></x>"#, None);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));

        // Attribute value.
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/xml");
        tx.process_request_headers();
        tx.set_request_body(br#"<x><a v="payload"/></x>"#, None);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_json_body_is_flattened_into_args() {
        let rs = rules(r#"SecRule ARGS "@rx payload" "id:1,phase:2,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/json");
        tx.process_request_headers();
        tx.set_request_body(br#"{"field": "payload"}"#, None);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn request_body_is_not_populated_for_a_parsed_format() {
        // A rule targeting REQUEST_BODY must not match raw XML or JSON that
        // the request never meant as form data. This is a false-positive
        // source that 16 stages of the CRS suite exist to catch.
        let rs = rules(r#"SecRule REQUEST_BODY "@rx payload" "id:1,phase:2,deny""#);

        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/xml");
        tx.process_request_headers();
        tx.set_request_body(br#"<x><a>payload</a></x>"#, None);
        assert_eq!(tx.process_request_body(), Verdict::Allow);

        // A urlencoded body does populate it.
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        tx.set_request_body(b"q=payload", None);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn force_request_body_variable_exposes_an_unparsed_body() {
        // CRS rule 901340 does exactly this for a content type with no
        // processor, so rules can still inspect the raw bytes.
        let rs = rules(
            r#"
SecRule REQBODY_PROCESSOR "!@rx (?:URLENCODED|MULTIPART|XML|JSON)" "id:1,phase:1,pass,nolog,ctl:forceRequestBodyVariable=On"
SecRule REQUEST_BODY "@rx payload" "id:2,phase:2,deny"
"#,
        );
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/octet-stream");
        tx.process_request_headers();
        tx.set_request_body(b"raw payload here", None);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn an_unsupported_xpath_is_a_compile_error() {
        let directives = parse(
            r#"SecRule XML:/root/child "@rx x" "id:1,phase:2,deny""#,
            "test.conf",
        )
        .unwrap();
        let err = RuleSet::compile(&directives, &NoDataLoader).unwrap_err();
        assert!(matches!(
            err,
            crate::engine::CompileError::UnsupportedXPath { .. }
        ));
    }

    #[test]
    fn later_phases_do_not_run_after_a_denial() {
        let rs = rules(
            r#"
SecRule ARGS "@rx attack" "id:1,phase:1,deny"
SecAction "id:2,phase:2,pass,nolog,setvar:'tx.phase2_ran=1'"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
        tx.process_request_body();
        assert_eq!(tx.vars.tx_get("phase2_ran"), None);
    }

    #[test]
    fn response_phases_inspect_response_variables() {
        let rs = rules(r#"SecRule RESPONSE_BODY "@rx secret" "id:1,phase:4,deny""#);
        let mut tx = get(&rs, "/");
        tx.process_request_headers();
        tx.process_request_body();
        tx.set_response_status(200);
        tx.process_response_headers();
        tx.set_response_body(b"this contains a secret");
        assert!(matches!(tx.process_response_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn multi_match_tests_intermediate_transformation_results() {
        // Without multiMatch only the fully transformed value is tested. With
        // it, the value after each step is tested too.
        let rs = rules(
            r#"SecRule ARGS "@rx ^attack$" "id:1,phase:1,deny,multiMatch,t:none,t:lowercase""#,
        );
        let mut tx = get(&rs, "/?q=ATTACK");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_count_target_respects_its_selector() {
        // Counting the whole collection instead of the selected member makes
        // every presence check true, which fires the rules that test for a
        // header being absent. That silently broke five CRS protocol rules.
        let rs = rules(r#"SecRule &REQUEST_HEADERS:Transfer-Encoding "@ge 1" "id:1,phase:1,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", "/", "HTTP/1.1");
        tx.add_request_header("Host", "example.test");
        tx.add_request_header("User-Agent", "curl");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);

        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", "/", "HTTP/1.1");
        tx.add_request_header("Transfer-Encoding", "chunked");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn counting_an_absent_tx_variable_gives_zero() {
        // How CRS installs its defaults: `&TX:x "@eq 0"` then setvar.
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.other=1'"
SecRule &TX:allowed_methods "@eq 0" "id:2,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD'"
SecRule REQUEST_METHOD "!@within %{tx.allowed_methods}" "id:3,phase:1,deny"
"#,
        );
        let mut tx = get(&rs, "/");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert_eq!(tx.vars.tx_get("allowed_methods"), Some(&b"GET HEAD"[..]));
    }

    #[test]
    fn block_resolves_to_the_default_action_not_to_deny() {
        // ModSecurity's built-in default is `pass`, and CRS depends on it: its
        // `block` rules are meant to score, with the denial coming from an
        // explicit `deny` later. Treating `block` as deny makes the first
        // matching rule terminate the request and defeats anomaly scoring.
        let rs = rules(
            r#"
SecRule ARGS "@rx attack" "id:1,phase:1,block,setvar:'tx.score=+5'"
SecRule TX:SCORE "@ge 10" "id:2,phase:1,deny"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert_eq!(tx.anomaly_score("score"), 5);
    }

    #[test]
    fn sec_default_action_makes_block_disruptive() {
        let rs = rules(
            r#"
SecDefaultAction "phase:1,log,auditlog,deny,status:406"
SecRule ARGS "@rx attack" "id:1,phase:1,block"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(
            tx.process_request_headers(),
            Verdict::Deny {
                status: 406,
                rule_id: 1
            }
        );
    }

    #[test]
    fn a_rule_with_no_phase_defaults_to_phase_two() {
        let rs = rules(r#"SecRule ARGS "@rx attack" "id:1,deny""#);
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn accessors_report_the_transaction_state() {
        let rs = rules(
            r#"SecRule ARGS "@rx attack" "id:7,phase:1,pass,msg:'hit',setvar:'tx.score=+3'""#,
        );
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.set_remote_addr("203.0.113.9");
        tx.process_uri("GET", "/?q=attack", "HTTP/1.1");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        assert_eq!(*tx.verdict(), Verdict::Allow);
        assert_eq!(tx.matches().len(), 1);
        assert_eq!(tx.matched_ids(), vec![7]);
        assert_eq!(tx.last_completed_phase(), Some(Phase::RequestHeaders));
        assert_eq!(tx.anomaly_score("score"), 3);
        assert_eq!(tx.vars.remote_addr, b"203.0.113.9");
    }

    #[test]
    fn a_response_header_rule_can_block() {
        let rs = rules(r#"SecRule RESPONSE_HEADERS:X-Leak "@streq yes" "id:1,phase:3,deny""#);
        let mut tx = get(&rs, "/");
        tx.process_request_headers();
        tx.process_request_body();
        tx.set_response_status(200);
        tx.add_response_header("X-Leak", "yes");
        assert!(matches!(
            tx.process_response_headers(),
            Verdict::Deny { .. }
        ));
    }

    #[test]
    fn phase_five_logging_runs_without_blocking() {
        let rs = rules(r#"SecAction "id:1,phase:5,pass,nolog,setvar:'tx.logged=1'""#);
        let mut tx = get(&rs, "/");
        tx.process_request_headers();
        assert_eq!(tx.process_logging(), Verdict::Allow);
        assert_eq!(tx.vars.tx_get("logged"), Some(&b"1"[..]));
    }

    #[test]
    fn phase_five_logging_runs_after_a_block() {
        // A phase-2 block must not stop phase 5: the logging phase runs on a
        // blocked transaction too, and its verdict is unchanged.
        let rs = rules(
            r#"
SecRule ARGS "@rx attack" "id:1,phase:2,deny,status:403"
SecAction "id:2,phase:5,pass,setvar:'tx.logged=1'"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        tx.process_request_headers();
        assert!(matches!(
            tx.process_request_body(),
            Verdict::Deny { rule_id: 1, .. }
        ));
        assert!(matches!(
            tx.process_logging(),
            Verdict::Deny { rule_id: 1, .. }
        ));
        assert_eq!(
            tx.vars.tx_get("logged"),
            Some(&b"1"[..]),
            "phase 5 must run and apply its setvar even after a block"
        );
        assert!(tx.matched_ids().contains(&2), "the phase-5 rule must match");
    }

    #[test]
    fn a_disruptive_action_in_phase_five_does_not_change_the_verdict() {
        // Phase 5 cannot intercept. A (malformed) deny there is ignored and an
        // allowed transaction stays allowed.
        let rs = rules(r#"SecRule REMOTE_ADDR "@rx ." "id:1,phase:5,deny,status:403""#);
        let mut tx = get(&rs, "/");
        tx.set_remote_addr("203.0.113.7");
        tx.process_request_headers();
        assert_eq!(tx.process_logging(), Verdict::Allow);
    }

    #[test]
    fn a_phase_three_block_still_skips_phase_four() {
        // Only phase 5 is exempt from the stop-after-block rule.
        let rs = rules(
            r#"
SecRule RESPONSE_HEADERS:X-Leak "@streq yes" "id:1,phase:3,deny,status:403"
SecRule RESPONSE_BODY "@rx secret" "id:2,phase:4,pass,setvar:'tx.body_ran=1'"
"#,
        );
        let mut tx = get(&rs, "/");
        tx.process_request_headers();
        tx.process_request_body();
        tx.set_response_status(200);
        tx.add_response_header("X-Leak", "yes");
        assert!(matches!(
            tx.process_response_headers(),
            Verdict::Deny { rule_id: 1, .. }
        ));
        tx.set_response_body(b"this leaks a secret");
        tx.process_response_body();
        assert_eq!(
            tx.vars.tx_get("body_ran"),
            None,
            "phase 4 must not run after a phase-3 block"
        );
    }

    #[test]
    fn ctl_rule_remove_by_id_disables_a_later_rule() {
        // A range form covers the id, so rule 2 is switched off before it runs.
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=900-1000"
SecRule ARGS "@rx attack" "id:950,phase:1,deny"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
    }

    #[test]
    fn ctl_rule_remove_by_tag_disables_a_tagged_rule() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=noisy"
SecRule ARGS "@rx attack" "id:2,phase:1,deny,tag:noisy"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
    }

    #[test]
    fn ctl_rule_remove_target_drops_one_variable_from_one_rule() {
        // The by-id form removes ARGS:allowed from rule 2 only.
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:allowed"
SecRule ARGS "@rx attack" "id:2,phase:1,deny"
"#,
        );
        let mut tx = get(&rs, "/?allowed=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        // A different argument is still inspected.
        let mut tx = get(&rs, "/?other=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn ctl_rule_remove_target_by_tag_drops_a_variable_from_tagged_rules() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=grp;ARGS:allowed"
SecRule ARGS "@rx attack" "id:2,phase:1,deny,tag:grp"
"#,
        );
        let mut tx = get(&rs, "/?allowed=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
    }

    #[test]
    fn ctl_request_body_processor_forces_a_parser() {
        // Force JSON parsing for a body whose content type would select nothing.
        let rs = rules(
            r#"
SecRule REQUEST_HEADERS:X-Kind "@streq json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule ARGS "@rx payload" "id:2,phase:2,deny"
"#,
        );
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("POST", "/", "HTTP/1.1");
        tx.add_request_header("X-Kind", "json");
        tx.add_request_header("Content-Type", "application/octet-stream");
        tx.process_request_headers();
        tx.set_request_body(br#"{"a":"payload"}"#, None);
        assert!(matches!(tx.process_request_body(), Verdict::Deny { .. }));
    }

    #[test]
    fn ctl_rule_engine_off_stops_all_further_evaluation() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecRule ARGS "@rx attack" "id:2,phase:1,deny"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
    }

    #[test]
    fn ctl_rule_engine_detection_only_records_without_blocking() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule ARGS "@rx attack" "id:2,phase:1,deny,msg:'seen'"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert_eq!(tx.process_request_headers(), Verdict::Allow);
        // The attack rule matched (and recorded) even though nothing blocked.
        assert!(tx.matched_ids().contains(&2));
    }

    #[test]
    fn ctl_audit_engine_is_accepted_and_changes_nothing() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,ctl:auditEngine=Off"
SecRule ARGS "@rx attack" "id:2,phase:1,deny"
"#,
        );
        let mut tx = get(&rs, "/?q=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn a_semicolon_separates_urlencoded_pairs_and_blanks_are_skipped() {
        let rs = rules(r#"SecRule ARGS:b "@rx attack" "id:1,phase:1,deny""#);
        let mut tx = get(&rs, "/?a=1;;b=attack");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn cookie_values_are_trimmed_and_blank_cookies_skipped() {
        let rs = rules(r#"SecRule REQUEST_COOKIES:sid "@streq abc" "id:1,phase:1,deny""#);
        let mut tx = Transaction::new(&rs, EngineMode::Blocking);
        tx.process_uri("GET", "/", "HTTP/1.1");
        tx.add_request_header("Cookie", "  ; sid = abc ; ");
        assert!(matches!(tx.process_request_headers(), Verdict::Deny { .. }));
    }

    #[test]
    fn setvar_subtract_lowers_a_score() {
        let rs = rules(
            r#"
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.score=10'"
SecAction "id:2,phase:1,pass,nolog,setvar:'tx.score=-4'"
"#,
        );
        let mut tx = get(&rs, "/");
        tx.process_request_headers();
        assert_eq!(tx.anomaly_score("score"), 6);
    }
}
