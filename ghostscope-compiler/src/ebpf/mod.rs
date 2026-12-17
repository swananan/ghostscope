//! eBPF code generation module
//!
//! This module handles LLVM IR generation and eBPF bytecode compilation
//! for GhostScope tracing programs.

pub mod codegen; // New instruction analysis and variable resolution
mod comparison_scratch;
pub mod context;
pub mod dwarf_bridge;
mod dwarf_pieces;
pub mod expression;
mod expression_plan;
pub mod helper_functions;
pub mod instruction; // New staged transmission and ringbuf messaging
mod invocation;
pub mod maps;
mod pointer_range;
mod runtime_binding;
mod traversal;
pub mod variables;

// Re-export main types for convenience
pub use context::*;
