mod mrs;
mod redir;
mod target;
#[cfg(feature = "full")]
include!("full.rs");
#[cfg(all(feature = "openwrt", not(feature = "full")))]
include!("openwrt.rs");
#[cfg(not(any(feature = "full", feature = "openwrt")))]
compile_error!("Select full or openwrt");
