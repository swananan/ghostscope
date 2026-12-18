//! Loaded object file: complete DWARF data for a single binary

pub(crate) mod cpp;
pub(crate) mod function_lookup;
pub(crate) mod globals;
pub(crate) mod loaded;
pub(crate) mod loading;
pub(crate) mod source_location;
pub(crate) mod type_context;
pub(crate) mod unwind;
pub(crate) mod variables;

#[cfg(test)]
mod supplementary_index_tests;

pub(crate) use loaded::LoadedObjfile;
pub(crate) use unwind::ModuleUnwindInfo;
