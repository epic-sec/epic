#![no_std]
// No default feature: the contract only exists with one of them on, so a
// feature gate here is how the crate is deployed, not a test-only switch.
#[cfg(feature = "use_light")]
mod light;
