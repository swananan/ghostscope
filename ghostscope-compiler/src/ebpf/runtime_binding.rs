use super::context::{CodeGenError, EbpfContext, Result};
use inkwell::values::{BasicValue, IntValue};

impl<'ctx, 'dw> EbpfContext<'ctx, 'dw> {
    /// Volatile reads keep load-time values intact through LLVM optimization.
    fn runtime_binding_value(&self, name: &str) -> Result<IntValue<'ctx>> {
        let ty = self.context.i64_type();
        let global = self.module.get_global(name).unwrap_or_else(|| {
            let global = self.module.add_global(ty, None, name);
            global.set_initializer(&ty.const_zero());
            global.set_constant(true);
            global.set_section(Some(".rodata"));
            global.set_alignment(8);
            global
        });
        let value = self
            .builder
            .build_load(ty, global.as_pointer_value(), name)
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        value
            .as_instruction_value()
            .expect("load is an instruction")
            .set_volatile(true)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        Ok(value.into_int_value())
    }

    pub(crate) fn pid_namespace_values(
        &self,
        offsets: bool,
    ) -> Result<Option<(IntValue<'ctx>, IntValue<'ctx>)>> {
        if self.compile_options.runtime_pid_binding {
            let (dev, inode) = if offsets {
                ("gs_offsets_ns_dev", "gs_offsets_ns_ino")
            } else {
                ("gs_special_ns_dev", "gs_special_ns_ino")
            };
            return Ok(Some((
                self.runtime_binding_value(dev)?,
                self.runtime_binding_value(inode)?,
            )));
        }
        let namespace = if offsets {
            self.compile_options.proc_offsets_pid_ns
        } else if let Some(crate::PidFilterSpec::NamespaceTgid { pid_ns, .. }) =
            self.compile_options.pid_filter_spec
        {
            Some(pid_ns)
        } else {
            self.compile_options.special_pid_ns
        };
        Ok(namespace
            .and_then(|ns| ns.helper_dev_inode())
            .map(|(dev, ino)| {
                (
                    self.context.i64_type().const_int(dev, false),
                    self.context.i64_type().const_int(ino, false),
                )
            }))
    }
}
