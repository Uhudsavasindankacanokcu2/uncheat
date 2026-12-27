pub mod audit;
pub mod bench;
pub mod diff;
pub mod hook;
pub mod json;
pub mod mcp;
pub mod mutate;
pub mod prove;
pub mod report;
pub mod selftest;
pub mod sha256;

#[cfg(test)]
mod tests {
    #[test]
    fn selftest_suite_passes() {
        let count = crate::selftest::run_selftest().expect("uncheat selftest failed");
        assert_eq!(count, 26);
    }
}
