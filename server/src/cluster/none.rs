//! Takes the place of the cluster where there is no Unix. The server runs on Linux only, but the
//! tests of the agent use this library on Windows, too.
use anyhow::Result;
use std::path::Path;

pub mod core {
    pub struct Key;
    impl std::str::FromStr for Key {
        type Err = anyhow::Error;
        fn from_str(_: &str) -> anyhow::Result<Self> {
            anyhow::bail!("a cluster needs Linux")
        }
    }
}
pub mod disk {
    pub fn whole(_: &std::path::Path) -> Option<Vec<u8>> {
        None
    }
}
pub mod evidence {
    pub async fn spread(_: &str) {}
}
pub fn clustered(_: &Path) -> bool {
    false
}
pub async fn confirmed() -> Result<(), String> {
    Ok(())
}
pub fn confirmed_here() -> Result<()> {
    Ok(())
}
pub fn may_write(_: &Path) -> Result<()> {
    Ok(())
}
