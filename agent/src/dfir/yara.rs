//! Looks for YARA rules. Left out without the feature `yara`, because the engine is
//! larger than the rest of the agent's own code. Rules that need modules other than
//! the built-in ones are refused with a clear message.
#[cfg(feature = "yara")]
mod engine {
    use boreal::compiler::{Compiler, CompilerParams};
    use boreal::scanner::{ScanError, ScanParams, Scanner};
    use std::time::Duration;

    pub struct Rules(Scanner);

    impl Rules {
        pub fn new(text: &str) -> Result<Self, String> {
            let mut c = Compiler::new();
            // Rules come from the server. They may not read files of this machine.
            c.set_params(CompilerParams::default().disable_includes(true));
            c.add_rules_str(text).map_err(|e| format!("the YARA rules have a mistake: {e}"))?;
            let mut s = c.finalize();
            s.set_scan_params(ScanParams::default().timeout_duration(Some(Duration::from_secs(10))).string_max_nb_matches(100));
            Ok(Self(s))
        }
        /// Names of the rules that match.
        pub fn scan(&self, b: &[u8]) -> Vec<String> {
            let r = match self.0.scan_mem(b) {
                Ok(r) | Err((ScanError::Timeout, r)) => r,
                Err(_) => return vec![],
            };
            r.rules.iter().take(20).map(|r| r.name.to_string()).collect()
        }
    }
}
#[cfg(not(feature = "yara"))]
mod engine {
    pub struct Rules;
    impl Rules {
        pub fn new(_: &str) -> Result<Self, String> {
            Err("this agent was built without YARA".into())
        }
        pub fn scan(&self, _: &[u8]) -> Vec<String> {
            vec![]
        }
    }
}
pub use engine::Rules;

#[cfg(all(test, feature = "yara"))]
#[test]
fn rules_match_and_mistakes_are_named() {
    let r = Rules::new("rule evil { strings: $a = \"EVIL-MARK\" $b = { 4D 5A ?? 00 } condition: any of them }").unwrap();
    assert_eq!((r.scan(b"xx EVIL-MARK"), r.scan(b"nothing").len()), (vec!["evil".to_string()], 0));
    assert!(Rules::new("rule x {").is_err());
    assert!(Rules::new("include \"/etc/passwd\"").is_err());
}
