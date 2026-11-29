use ghostscope_dwarf::{DwarfAnalyzer, ModuleAddress, PreparedDisplayRange};
use object::{Object, ObjectSymbol};

#[tokio::test]
async fn saved_display_ranges_preserve_inline_and_line_boundaries() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("inline.c");
    let binary = directory.path().join("inline");
    std::fs::write(
        &source,
        r#"
static __attribute__((always_inline)) inline int inner(int value) {
    asm volatile("" : "+r"(value));
    return value + 7;
}
__attribute__((noinline)) int outer(int value) {
    int first = inner(value);
    if (first > 10) return inner(first * 2);
    return first - 3;
}
int main(int argc, char **argv) { return outer(argc); }
"#,
    )?;
    let output = std::process::Command::new("cc")
        .args(["-g", "-O2"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()?;
    anyhow::ensure!(output.status.success(), "{output:?}");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
    let saved = analyzer.prepare_display_ranges(&binary, 4096)?;
    let encoded = postcard::to_stdvec(&saved)?;
    let restored: Vec<PreparedDisplayRange> = postcard::from_bytes(&encoded)?;
    assert_eq!(saved, restored);
    assert!(analyzer.prepare_display_ranges(&binary, 1).is_err());
    let bytes = std::fs::read(&binary)?;
    let object = object::File::parse(bytes.as_slice())?;
    let outer = object
        .symbols()
        .find(|symbol| symbol.name() == Ok("outer"))
        .unwrap();
    let mut inline_seen = false;
    // Check every byte, including interval interiors and ends. A missing inline
    // or line boundary would incorrectly reuse the preceding PC's metadata.
    for pc in outer.address()..outer.address() + outer.size() {
        let range = restored
            .iter()
            .find(|range| range.start <= pc && pc < range.end)
            .unwrap();
        for full in [false, true] {
            let live =
                analyzer.resolve_pc_for_display(&ModuleAddress::new(binary.clone(), pc), full)?;
            let saved = if full { &range.full } else { &range.short };
            assert_eq!(saved.function, live.function_name, "pc={pc:#x}");
            assert_eq!(saved.location, live.line.map(Into::into), "pc={pc:#x}");
            assert_eq!(
                saved.inline_frames.len(),
                live.inline_chain.len(),
                "pc={pc:#x}"
            );
            for (saved, live) in saved.inline_frames.iter().zip(&live.inline_chain) {
                assert_eq!(saved.function, live.function_name, "pc={pc:#x}");
                assert_eq!(
                    saved.location,
                    live.call_site.clone().map(Into::into),
                    "pc={pc:#x}"
                );
            }
            inline_seen |= !saved.inline_frames.is_empty();
        }
    }
    assert!(inline_seen, "fixture must exercise inline display");
    Ok(())
}
