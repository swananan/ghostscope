//! Trace persistence module for saving and loading trace configurations
//!
//! This module provides functionality to save active traces to script files
//! and load them back, preserving their state (enabled/disabled) and full
//! script content.

use jiff::ZonedDateTime;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use crate::events::{TraceDefinition, TraceStatus};

/// Represents a single trace configuration for persistence
#[derive(Debug, Clone)]
pub struct TraceConfig {
    pub id: u32,
    pub target: String,                       // Function name or file:line
    pub script: String,                       // Full script content
    pub status: TraceStatus,                  // Active, Disabled, or Failed
    pub binary_path: String,                  // Associated binary
    pub selected_index: Option<NonZeroUsize>, // Optional selected index for multi-address targets
}

/// Filter options for saving traces
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SaveFilter {
    All,      // Save all traces
    Enabled,  // Save only enabled traces
    Disabled, // Save only disabled traces
}

/// Result of a save operation
#[derive(Debug)]
pub struct SaveResult {
    pub filename: PathBuf,
    pub saved_count: usize,
    pub total_count: usize,
}

/// Result of a load operation
#[derive(Debug)]
pub struct LoadResult {
    pub filename: PathBuf,
    pub loaded_count: usize,
    pub enabled_count: usize,
    pub disabled_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptLexState {
    Code,
    String,
    LineComment,
    BlockComment,
}

/// Tracks brace depth while ignoring braces inside script strings and comments.
struct TraceBlockScanner {
    depth: usize,
    state: ScriptLexState,
}

impl TraceBlockScanner {
    fn after_opening_brace() -> Self {
        Self {
            depth: 1,
            state: ScriptLexState::Code,
        }
    }

    /// Return the byte offset of the closing brace that matches the outer trace block.
    fn scan(&mut self, input: &str) -> Option<usize> {
        let bytes = input.as_bytes();
        let mut index = 0;

        while index < bytes.len() {
            match self.state {
                ScriptLexState::Code => match bytes[index] {
                    b'"' => {
                        self.state = ScriptLexState::String;
                        index += 1;
                    }
                    b'/' if bytes.get(index + 1) == Some(&b'/') => {
                        self.state = ScriptLexState::LineComment;
                        index += 2;
                    }
                    b'/' if bytes.get(index + 1) == Some(&b'*') => {
                        self.state = ScriptLexState::BlockComment;
                        index += 2;
                    }
                    b'{' => {
                        self.depth += 1;
                        index += 1;
                    }
                    b'}' => {
                        self.depth -= 1;
                        if self.depth == 0 {
                            return Some(index);
                        }
                        index += 1;
                    }
                    _ => index += 1,
                },
                ScriptLexState::String => match bytes[index] {
                    b'"' => {
                        self.state = ScriptLexState::Code;
                        index += 1;
                    }
                    _ => index += 1,
                },
                ScriptLexState::LineComment => {
                    if bytes[index] == b'\n' {
                        self.state = ScriptLexState::Code;
                    }
                    index += 1;
                }
                ScriptLexState::BlockComment => {
                    if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        self.state = ScriptLexState::Code;
                        index += 2;
                    } else {
                        index += 1;
                    }
                }
            }
        }

        None
    }

    fn finish_line(&mut self) {
        if self.state == ScriptLexState::LineComment {
            self.state = ScriptLexState::Code;
        }
    }
}

/// Main trace persistence handler
pub struct TracePersistence {
    /// Current trace configurations indexed by ID
    traces: HashMap<u32, TraceConfig>,
    /// Binary path for the current session
    binary_path: Option<String>,
    /// Process ID for the current session
    pid: Option<u32>,
}

impl Default for TracePersistence {
    fn default() -> Self {
        Self::new()
    }
}

impl TracePersistence {
    /// Create a new trace persistence handler
    pub fn new() -> Self {
        Self {
            traces: HashMap::new(),
            binary_path: None,
            pid: None,
        }
    }

    /// Update binary path for the session
    pub fn set_binary_path(&mut self, path: String) {
        self.binary_path = Some(path);
    }

    /// Update process ID for the session
    pub fn set_pid(&mut self, pid: u32) {
        self.pid = Some(pid);
    }

    /// Add or update a trace configuration
    pub fn add_trace(&mut self, config: TraceConfig) {
        self.traces.insert(config.id, config);
    }

    /// Remove a trace configuration
    pub fn remove_trace(&mut self, id: u32) -> Option<TraceConfig> {
        self.traces.remove(&id)
    }

    /// Update trace status
    pub fn update_trace_status(&mut self, id: u32, status: TraceStatus) {
        if let Some(trace) = self.traces.get_mut(&id) {
            trace.status = status;
        }
    }

    /// Get all traces matching the filter
    pub fn get_filtered_traces(&self, filter: SaveFilter) -> Vec<&TraceConfig> {
        self.traces
            .values()
            .filter(|t| match filter {
                SaveFilter::All => true,
                SaveFilter::Enabled => matches!(t.status, TraceStatus::Active),
                SaveFilter::Disabled => matches!(t.status, TraceStatus::Disabled),
            })
            .collect()
    }

    /// Save traces to a file
    pub fn save_traces(
        &self,
        filename: Option<&str>,
        filter: SaveFilter,
    ) -> io::Result<SaveResult> {
        // Use provided filename or generate default
        let path = if let Some(name) = filename {
            // Use filename exactly as provided - no extension added
            PathBuf::from(name)
        } else {
            // Generate default filename with .gs extension
            self.generate_default_filename()
        };

        // Get traces to save
        let traces = self.get_filtered_traces(filter);
        if traces.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "No traces to save",
            ));
        }

        // Generate file content
        let content = self.generate_save_content(&traces, filter);

        // Write to file
        fs::write(&path, content)?;

        Ok(SaveResult {
            filename: path,
            saved_count: traces.len(),
            total_count: self.traces.len(),
        })
    }

    /// Generate default filename with timestamp
    fn generate_default_filename(&self) -> PathBuf {
        let timestamp = ZonedDateTime::now().strftime("%Y%m%d_%H%M%S");
        let binary_name = self
            .binary_path
            .as_ref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("program");

        PathBuf::from(format!("traces_{binary_name}_{timestamp}.gs"))
    }

    /// Generate the content for the save file
    fn generate_save_content(&self, traces: &[&TraceConfig], filter: SaveFilter) -> String {
        let mut content = String::new();

        // Write header
        content.push_str(&self.generate_header(traces.len(), filter));
        content.push('\n');

        // Write each trace
        for (idx, trace) in traces.iter().enumerate() {
            if idx > 0 {
                content.push('\n');
            }
            content.push_str(&self.generate_trace_section(trace));
        }

        content
    }

    /// Generate file header with metadata
    fn generate_header(&self, trace_count: usize, filter: SaveFilter) -> String {
        let mut header = String::new();

        // File identification
        header.push_str("// GhostScope Trace Save File v1.0\n");

        // Timestamp
        let timestamp = ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S");
        header.push_str(&format!("// Generated: {timestamp}\n"));

        // Binary information
        if let Some(ref binary) = self.binary_path {
            header.push_str(&format!("// Binary: {binary}\n"));
        }

        // PID information (if available)
        if let Some(pid) = self.pid {
            header.push_str(&format!("// PID: {pid}\n"));
        }

        // Filter information
        let filter_desc = match filter {
            SaveFilter::All => "all",
            SaveFilter::Enabled => "enabled only",
            SaveFilter::Disabled => "disabled only",
        };
        header.push_str(&format!("// Filter: {filter_desc}\n"));

        // Trace count summary
        let enabled_count = self
            .traces
            .values()
            .filter(|t| matches!(t.status, TraceStatus::Active))
            .count();
        let disabled_count = self
            .traces
            .values()
            .filter(|t| matches!(t.status, TraceStatus::Disabled))
            .count();

        header.push_str(&format!(
            "// Traces: {trace_count} total ({enabled_count} enabled, {disabled_count} disabled)\n"
        ));

        header
    }

    /// Generate a single trace section
    fn generate_trace_section(&self, trace: &TraceConfig) -> String {
        let mut section = String::new();

        // Section separator
        section.push_str("// ========================================\n");

        // Trace metadata
        let status_str = match trace.status {
            TraceStatus::Active => "ENABLED",
            TraceStatus::Disabled => "DISABLED",
            TraceStatus::Failed => "FAILED",
        };

        section.push_str(&format!(
            "// Trace {}: {} [{}]\n",
            trace.id, trace.target, status_str
        ));
        section.push_str(&format!("// Target: {}\n", trace.target));
        section.push_str(&format!("// Status: {}\n", trace.status));
        if let Some(idx) = trace.selected_index {
            section.push_str(&format!("// Index: {idx}\n"));
        }
        section.push_str("// ========================================\n");

        // Add disabled marker if needed
        if matches!(trace.status, TraceStatus::Disabled) {
            section.push_str("//@disabled\n");
        }

        // Trace command and script
        let script_block = Self::format_trace_block(&trace.script, &trace.target);
        section.push_str(&script_block);

        section
    }

    /// Wrap raw script body with a trace header/brace pair
    fn wrap_script_body(target: &str, body: &str) -> String {
        let mut wrapped = String::new();
        wrapped.push_str(&format!("trace {target} {{\n"));

        if body.trim().is_empty() {
            wrapped.push_str("}\n");
            return wrapped;
        }

        for line in body.lines() {
            wrapped.push_str("    ");
            wrapped.push_str(line);
            wrapped.push('\n');
        }

        wrapped.push_str("}\n");
        wrapped
    }

    /// Normalize script content into canonical trace block format
    fn format_trace_block(script: &str, target: &str) -> String {
        if let Some(body) = Self::extract_trace_body(script) {
            let dedented = Self::dedent_body(&body);
            let trimmed = dedented.trim_end_matches(['\r', '\n']);
            Self::wrap_script_body(target, trimmed)
        } else {
            Self::wrap_script_body(target, script)
        }
    }

    /// Extract the body of an existing trace block without counting braces in
    /// strings or comments.
    fn extract_trace_body(script: &str) -> Option<String> {
        let trimmed = script.trim();
        if !trimmed.starts_with("trace ") {
            return None;
        }

        let bytes = trimmed.as_bytes();
        let mut start_brace = None;
        let mut quoted = false;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                quoted = !quoted;
            } else if b == b'{' && !quoted {
                start_brace = Some(idx);
                break;
            }
        }
        let start = start_brace?;
        let mut scanner = TraceBlockScanner::after_opening_brace();
        let relative_end = scanner.scan(&trimmed[start + 1..])?;
        let end = start + 1 + relative_end;
        let raw_body = &trimmed[start + 1..end];
        let normalized = Self::trim_wrapped_body(raw_body);
        Some(normalized.to_string())
    }

    /// Trim surrounding whitespace/newlines around an extracted body
    fn trim_wrapped_body(body: &str) -> &str {
        let mut slice = body.trim_end_matches(['\r', '\n', ' ', '\t']);
        loop {
            if slice.starts_with("\r\n") {
                slice = &slice[2..];
            } else if slice.starts_with('\n') || slice.starts_with('\r') {
                slice = &slice[1..];
            } else {
                break;
            }
        }
        slice
    }

    /// Remove common indentation so we can re-indent consistently in the save file
    fn dedent_body(body: &str) -> String {
        let lines: Vec<&str> = body.lines().collect();
        let indent = lines
            .iter()
            .filter_map(|line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(
                        line.as_bytes()
                            .iter()
                            .take_while(|&&b| b == b' ' || b == b'\t')
                            .count(),
                    )
                }
            })
            .min()
            .unwrap_or(0);

        if indent == 0 {
            return body.to_string();
        }

        let mut result = String::new();
        for (idx, line) in lines.iter().enumerate() {
            let line = *line;
            if idx > 0 {
                result.push('\n');
            }
            if line.trim().is_empty() {
                continue;
            }
            let skip = indent.min(line.len());
            let content = line.get(skip..).unwrap_or("");
            result.push_str(content.trim_end_matches('\r'));
        }

        result
    }

    /// Parse a saved trace file for loading
    pub fn parse_trace_file(content: &str) -> io::Result<Vec<TraceDefinition>> {
        let mut traces = Vec::new();
        let mut current_target: Option<String> = None;
        let mut in_script = false;
        let mut script_lines = Vec::new();
        let mut pending_disabled = false;
        let mut pending_index: Option<NonZeroUsize> = None;
        let mut block_scanner: Option<TraceBlockScanner> = None;

        for (line_index, line) in content.lines().enumerate() {
            let trimmed = line.trim();

            if !in_script {
                // Check for disabled marker
                if trimmed == "//@disabled" {
                    pending_disabled = true;
                    continue;
                }

                // Parse optional index metadata line (e.g., "// Index: 3")
                if let Some(rest) = trimmed.strip_prefix("// Index:") {
                    let val = rest.trim();
                    pending_index = Some(val.parse::<NonZeroUsize>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "Invalid trace address index '{val}' on line {}",
                                line_index + 1
                            ),
                        )
                    })?);
                    continue;
                }

                // Check for trace command start
                if trimmed.starts_with("trace ") && trimmed.ends_with(" {") {
                    // Extract target from trace command
                    let target = trimmed
                        .strip_prefix("trace ")
                        .and_then(|s| s.strip_suffix(" {"))
                        .unwrap_or("")
                        .to_string();

                    current_target = Some(target);
                    in_script = true;
                    script_lines.clear();
                    block_scanner = Some(TraceBlockScanner::after_opening_brace());
                    continue;
                }
            }

            if !in_script {
                continue;
            }

            // Remove leading indentation (4 spaces)
            let script_line = if let Some(stripped) = line.strip_prefix("    ") {
                stripped
            } else {
                line
            };
            let Some(scanner) = block_scanner.as_mut() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing trace block scanner state",
                ));
            };
            let closing_brace = scanner.scan(script_line);
            scanner.finish_line();

            if let Some(closing_index) = closing_brace {
                if !script_line[..closing_index].trim().is_empty()
                    || !script_line[closing_index + 1..].trim().is_empty()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "trace block closing brace must be on its own line at line {}",
                            line_index + 1
                        ),
                    ));
                }

                let Some(target) = current_target.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing trace target while closing trace block",
                    ));
                };
                let script = script_lines.join("\n");
                traces.push(TraceDefinition {
                    target,
                    script,
                    enabled: !pending_disabled,
                    selected_index: pending_index,
                });
                pending_disabled = false;
                pending_index = None;
                in_script = false;
                block_scanner = None;
            } else {
                script_lines.push(script_line.to_string());
            }
        }

        if let Some(target) = current_target {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unterminated trace block for target '{target}'"),
            ));
        }

        Ok(traces)
    }

    /// Load traces from a file
    pub fn load_traces_from_file(filename: &str) -> io::Result<Vec<TraceDefinition>> {
        let content = fs::read_to_string(filename)?;
        Self::parse_trace_file(&content)
    }
}

/// Extension trait for command parsing
pub trait CommandParser {
    fn parse_save_traces_command(&self) -> Option<(Option<String>, SaveFilter)>;
}

impl CommandParser for str {
    fn parse_save_traces_command(&self) -> Option<(Option<String>, SaveFilter)> {
        let parts: Vec<&str> = self.split_whitespace().collect();

        if parts.len() < 2 || parts[0] != "save" || parts[1] != "traces" {
            return None;
        }

        match parts.len() {
            2 => {
                // save traces
                Some((None, SaveFilter::All))
            }
            3 => {
                // save traces <filename> or save traces enabled/disabled
                match parts[2] {
                    "enabled" => Some((None, SaveFilter::Enabled)),
                    "disabled" => Some((None, SaveFilter::Disabled)),
                    filename => Some((Some(filename.to_string()), SaveFilter::All)),
                }
            }
            4 => {
                // save traces enabled/disabled <filename>
                let filter = match parts[2] {
                    "enabled" => SaveFilter::Enabled,
                    "disabled" => SaveFilter::Disabled,
                    _ => return None,
                };
                Some((Some(parts[3].to_string()), filter))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_save_command() {
        // Basic save
        let (file, filter) = "save traces".parse_save_traces_command().unwrap();
        assert_eq!(file, None);
        assert_eq!(filter, SaveFilter::All);

        // Save with filename
        let (file, filter) = "save traces session.gs"
            .parse_save_traces_command()
            .unwrap();
        assert_eq!(file, Some("session.gs".to_string()));
        assert_eq!(filter, SaveFilter::All);

        // Save enabled only
        let (file, filter) = "save traces enabled".parse_save_traces_command().unwrap();
        assert_eq!(file, None);
        assert_eq!(filter, SaveFilter::Enabled);

        // Save disabled with filename
        let (file, filter) = "save traces disabled debug.gs"
            .parse_save_traces_command()
            .unwrap();
        assert_eq!(file, Some("debug.gs".to_string()));
        assert_eq!(filter, SaveFilter::Disabled);
    }

    #[test]
    fn module_function_trace_roundtrip_preserves_target_and_index() {
        for target in [
            r#"libfoo.so:"ns::Foo::bar(int, double) const""#,
            r#"libfoo.so:"run()::{lambda(int)#1}::operator()(int) const""#,
            r#"libfoo.so:"app::run::{{closure}}""#,
            r#"/opt//app/libfoo.so:"app::run::{{closure}}""#,
            r#""app::run::{{closure}}""#,
        ] {
            for script in [
                format!("trace {target} {{ print 42; }}"),
                TracePersistence::wrap_script_body(target, "print 42;"),
            ] {
                let block = TracePersistence::format_trace_block(&script, target);
                let traces =
                    TracePersistence::parse_trace_file(&format!("// Index: 2\n{block}")).unwrap();
                assert_eq!(traces.len(), 1);
                assert_eq!(traces[0].target, target);
                assert_eq!(traces[0].selected_index, NonZeroUsize::new(2));
                assert_eq!(traces[0].script, "print 42;", "target: {target}");
            }
        }
    }

    #[test]
    fn invalid_saved_index_cannot_select_all_addresses() {
        for index in ["0", "-1", "", "invalid"] {
            let script = format!("// Index: {index}\ntrace main {{\nprint 1;\n}}");
            let err = TracePersistence::parse_trace_file(&script).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn test_parse_trace_file() {
        let content = r#"// Header
//@disabled
trace main {
    print "hello";
    print "world";
}

trace foo {
    print "foo";
}"#;

        let traces = TracePersistence::parse_trace_file(content).unwrap();
        assert_eq!(traces.len(), 2);

        assert_eq!(traces[0].target, "main");
        assert!(!traces[0].enabled); // disabled trace
        assert_eq!(traces[0].script, "print \"hello\";\nprint \"world\";");

        assert_eq!(traces[1].target, "foo");
        assert!(traces[1].enabled); // enabled trace
        assert_eq!(traces[1].script, "print \"foo\";");
    }

    #[test]
    fn test_trace_blocks_ignore_braces_in_strings_and_comments() {
        for body in [
            r#"print "value={";"#,
            r#"print "value=}";"#,
            r#"print "path\";"#,
            "// }",
            "/* { */",
            "/*\n}\n*/",
            "if ready {\n    print \"}\";\n}",
            "//@disabled\n// Index: 99\nprint \"ok\";",
        ] {
            let block = TracePersistence::wrap_script_body("main", body);

            assert_eq!(
                TracePersistence::format_trace_block(&block, "main"),
                block,
                "failed to preserve block containing:\n{body}"
            );

            let traces = TracePersistence::parse_trace_file(&block)
                .unwrap_or_else(|error| panic!("failed to parse body {body:?}: {error}"));
            assert_eq!(traces.len(), 1, "failed to load body:\n{body}");
            assert_eq!(traces[0].script, body);
            assert!(traces[0].enabled);
            assert_eq!(traces[0].selected_index, None);
        }
    }

    #[test]
    fn test_parse_trace_file_rejects_unterminated_blocks() {
        for content in [
            "trace main {\n    print \"hello\";",
            "trace main {\n    print \"unterminated;\n}",
            "trace main {\n    /* unterminated\n}",
        ] {
            let error = TracePersistence::parse_trace_file(content)
                .expect_err("unterminated trace block should fail");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("unterminated trace block"));
            assert!(error.to_string().contains("main"));
        }
    }

    #[test]
    fn test_save_traces_avoids_double_wrapping() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let mut persistence = TracePersistence::new();
        persistence.add_trace(TraceConfig {
            id: 1,
            target: "main".to_string(),
            script: "trace main {\n    print \"hello\";\n}".to_string(),
            status: TraceStatus::Active,
            binary_path: "/bin/app".to_string(),
            selected_index: None,
        });

        let filename = std::env::temp_dir().join(format!(
            "ghostscope_trace_test_{}.gs",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let filename_str = filename.to_string_lossy().to_string();

        let result = persistence
            .save_traces(Some(&filename_str), SaveFilter::All)
            .expect("save traces succeeds");

        let saved = std::fs::read_to_string(&result.filename).expect("saved trace file readable");

        assert!(
            saved.contains("trace main {\n    print \"hello\";\n}\n"),
            "saved trace missing expected block:\n{saved}"
        );
        assert!(
            !saved.contains("trace main {\n    trace main"),
            "trace block was double wrapped:\n{saved}"
        );

        let parsed = TracePersistence::parse_trace_file(&saved).expect("saved file parses");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].target, "main");
        assert_eq!(parsed[0].script, "print \"hello\";");

        let _ = std::fs::remove_file(&result.filename);
    }
}
