#![cfg(test)]

//! A workspace's integration-test crate: the whole crate is test-only, and
//! its harness contracts live in child modules.

mod harness;
mod nested;
