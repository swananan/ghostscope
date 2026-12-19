#[allow(dead_code)]
mod common;

use anyhow::Context;
use common::{init, runner::GhostscopeRunner, targets::TargetLauncher};
use gimli::write::{
    Address, AttributeValue, Dwarf, EndianVec, Expression, LineProgram, Sections, Unit,
};
use object::{Object, ObjectSymbol};
use std::{fs, path::Path, process::Command};

fn run_command(command: &mut Command) -> anyhow::Result<()> {
    let output = command
        .output()
        .with_context(|| format!("failed to run {command:?}"))?;
    anyhow::ensure!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

const ARG0: u16 = if cfg!(target_arch = "aarch64") { 0 } else { 5 };
const ARG1: u16 = if cfg!(target_arch = "aarch64") { 1 } else { 4 };
const ARG2: u16 = if cfg!(target_arch = "aarch64") { 2 } else { 1 };
const SIMD0: u16 = if cfg!(target_arch = "aarch64") {
    64
} else {
    17
};

fn register_piece(expression: &mut Expression, register: u16, size: u64) {
    expression.op_reg(gimli::Register(register));
    expression.op_piece(size);
}

fn memory_piece(expression: &mut Expression, size: u64) {
    expression.op_breg(gimli::Register(ARG1), 0); // The second argument points to exactly three readable bytes.
    expression.op_piece(size);
}

fn add_piece_dwarf(binary: &Path) -> anyhow::Result<u64> {
    let bytes = fs::read(binary)?;
    let object = object::File::parse(bytes.as_slice())?;
    let symbol = object
        .symbols()
        .find(|symbol| symbol.name() == Ok("piece_probe"))
        .context("missing piece_probe")?;
    let pc = symbol.address();
    let mut dwarf = Dwarf::new();
    let id = dwarf.units.add(Unit::new(
        gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: 5,
            address_size: 8,
        },
        LineProgram::none(),
    ));
    let unit = dwarf.units.get_mut(id);
    let root = unit.root();
    unit.get_mut(root).set(
        gimli::DW_AT_language,
        AttributeValue::Language(gimli::DW_LANG_C11),
    );
    unit.get_mut(root).set(
        gimli::DW_AT_low_pc,
        AttributeValue::Address(Address::Constant(pc)),
    );
    unit.get_mut(root)
        .set(gimli::DW_AT_high_pc, AttributeValue::Udata(symbol.size()));
    let mut base = |name: &[u8], size, encoding| {
        let id = unit.add(root, gimli::DW_TAG_base_type);
        unit.get_mut(id)
            .set(gimli::DW_AT_name, AttributeValue::String(name.to_vec()));
        unit.get_mut(id)
            .set(gimli::DW_AT_byte_size, AttributeValue::Udata(size));
        unit.get_mut(id)
            .set(gimli::DW_AT_encoding, AttributeValue::Encoding(encoding));
        id
    };
    let unsigned = base(b"unsigned long", 8, gimli::DW_ATE_unsigned);
    let signed = base(b"int", 4, gimli::DW_ATE_signed);
    let array = unit.add(root, gimli::DW_TAG_array_type);
    unit.get_mut(array)
        .set(gimli::DW_AT_type, AttributeValue::UnitRef(signed));
    unit.get_mut(array)
        .set(gimli::DW_AT_byte_size, AttributeValue::Udata(16));
    let range = unit.add(array, gimli::DW_TAG_subrange_type);
    unit.get_mut(range)
        .set(gimli::DW_AT_count, AttributeValue::Udata(4));
    let mut structure = |name: &[u8], members: &[&[u8]]| {
        let id = unit.add(root, gimli::DW_TAG_structure_type);
        unit.get_mut(id)
            .set(gimli::DW_AT_name, AttributeValue::String(name.to_vec()));
        unit.get_mut(id).set(
            gimli::DW_AT_byte_size,
            AttributeValue::Udata(members.len() as u64 * 8),
        );
        for (index, name) in members.iter().enumerate() {
            let member = unit.add(id, gimli::DW_TAG_member);
            unit.get_mut(member)
                .set(gimli::DW_AT_name, AttributeValue::String(name.to_vec()));
            unit.get_mut(member)
                .set(gimli::DW_AT_type, AttributeValue::UnitRef(unsigned));
            unit.get_mut(member).set(
                gimli::DW_AT_data_member_location,
                AttributeValue::Udata(index as u64 * 8),
            );
        }
        id
    };
    let pair = structure(b"PiecePair", &[b"first", b"second"]);
    let mixed = structure(b"PieceMixed", &[b"first", b"middle", b"last"]);
    let implicit_holder = unit.add(root, gimli::DW_TAG_structure_type);
    unit.get_mut(implicit_holder).set(
        gimli::DW_AT_name,
        AttributeValue::String(b"ImplicitHolder".to_vec()),
    );
    unit.get_mut(implicit_holder)
        .set(gimli::DW_AT_byte_size, AttributeValue::Udata(20));
    let array_member = unit.add(implicit_holder, gimli::DW_TAG_member);
    unit.get_mut(array_member).set(
        gimli::DW_AT_name,
        AttributeValue::String(b"values".to_vec()),
    );
    unit.get_mut(array_member)
        .set(gimli::DW_AT_type, AttributeValue::UnitRef(array));
    unit.get_mut(array_member)
        .set(gimli::DW_AT_data_member_location, AttributeValue::Udata(4));
    let padded = unit.add(root, gimli::DW_TAG_structure_type);
    unit.get_mut(padded).set(
        gimli::DW_AT_name,
        AttributeValue::String(b"Padded".to_vec()),
    );
    unit.get_mut(padded)
        .set(gimli::DW_AT_byte_size, AttributeValue::Udata(8));
    let value_member = unit.add(padded, gimli::DW_TAG_member);
    unit.get_mut(value_member)
        .set(gimli::DW_AT_name, AttributeValue::String(b"value".to_vec()));
    unit.get_mut(value_member)
        .set(gimli::DW_AT_type, AttributeValue::UnitRef(signed));
    unit.get_mut(value_member)
        .set(gimli::DW_AT_data_member_location, AttributeValue::Udata(0));
    let padded_array = unit.add(root, gimli::DW_TAG_array_type);
    unit.get_mut(padded_array)
        .set(gimli::DW_AT_type, AttributeValue::UnitRef(padded));
    unit.get_mut(padded_array)
        .set(gimli::DW_AT_byte_size, AttributeValue::Udata(16));
    let padded_range = unit.add(padded_array, gimli::DW_TAG_subrange_type);
    unit.get_mut(padded_range)
        .set(gimli::DW_AT_count, AttributeValue::Udata(2));
    let function = unit.add(root, gimli::DW_TAG_subprogram);
    unit.get_mut(function).set(
        gimli::DW_AT_name,
        AttributeValue::String(b"piece_probe".to_vec()),
    );
    unit.get_mut(function).set(
        gimli::DW_AT_low_pc,
        AttributeValue::Address(Address::Constant(pc)),
    );
    unit.get_mut(function)
        .set(gimli::DW_AT_high_pc, AttributeValue::Udata(symbol.size()));

    let mut pair_location = Expression::new();
    register_piece(&mut pair_location, ARG0, 8);
    register_piece(&mut pair_location, ARG2, 8);
    let mut array_location = Expression::new();
    register_piece(&mut array_location, ARG0, 8);
    register_piece(&mut array_location, ARG2, 8);
    let mut mixed_location = Expression::new();
    register_piece(&mut mixed_location, ARG0, 8);
    memory_piece(&mut mixed_location, 3);
    mixed_location.op_implicit_value(vec![0x11, 0x22, 0x33, 0x44, 0x55].into_boxed_slice());
    mixed_location.op_piece(5);
    register_piece(&mut mixed_location, ARG2, 8);
    let mut scalar_location = Expression::new();
    register_piece(&mut scalar_location, ARG0, 4);
    register_piece(&mut scalar_location, ARG2, 4);
    let mut memory_scalar = Expression::new();
    memory_piece(&mut memory_scalar, 3);
    register_piece(&mut memory_scalar, ARG0, 5);
    let mut signed_location = Expression::new();
    memory_piece(&mut signed_location, 3);
    signed_location.op_constu(255);
    signed_location.op(gimli::DW_OP_stack_value);
    signed_location.op_piece(1);
    let mut implicit = Expression::new();
    implicit.op_implicit_value(
        (1u64.to_le_bytes().into_iter().chain(2u64.to_le_bytes()))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    implicit.op_piece(16);
    let mut implicit_field = Expression::new();
    implicit_field.op_implicit_value(
        [0i32, 11, 22, 33, 44]
            .into_iter()
            .flat_map(i32::to_le_bytes)
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let mut padded_location = Expression::new();
    register_piece(&mut padded_location, ARG0, 4);
    padded_location.op_piece(4);
    register_piece(&mut padded_location, ARG2, 4);
    padded_location.op_piece(4);
    let mut bad_read = Expression::new();
    register_piece(&mut bad_read, ARG0, 8);
    bad_read.op_addr(Address::Constant(1));
    bad_read.op_piece(8);
    register_piece(&mut bad_read, ARG2, 8);
    let mut broken_scalar = Expression::new();
    register_piece(&mut broken_scalar, ARG0, 4);
    broken_scalar.op_addr(Address::Constant(1));
    broken_scalar.op_piece(4);
    let mut zero_computed_scalar = Expression::new();
    register_piece(&mut zero_computed_scalar, ARG0, 4);
    // Anonymous mmap bytes immediately before the initialized tail are zero.
    zero_computed_scalar.op_breg(gimli::Register(ARG1), -4);
    zero_computed_scalar.op_deref_size(4);
    zero_computed_scalar.op(gimli::DW_OP_stack_value);
    zero_computed_scalar.op_piece(4);
    let mut computed_fault = Expression::new();
    register_piece(&mut computed_fault, ARG0, 8);
    computed_fault.op_breg(gimli::Register(ARG1), 0);
    computed_fault.op_deref_size(4);
    computed_fault.op(gimli::DW_OP_stack_value);
    computed_fault.op_piece(8);
    let mut computed_address_fault = Expression::new();
    register_piece(&mut computed_address_fault, ARG0, 8);
    computed_address_fault.op_breg(gimli::Register(ARG1), 0);
    computed_address_fault.op_deref_size(4);
    computed_address_fault.op_piece(8);
    let mut computed_ok = Expression::new();
    register_piece(&mut computed_ok, ARG0, 8);
    computed_ok.op_breg(gimli::Register(ARG1), 0);
    computed_ok.op_deref_size(2);
    computed_ok.op(gimli::DW_OP_stack_value);
    computed_ok.op_piece(8);
    let mut null_computed = Expression::new();
    register_piece(&mut null_computed, ARG0, 8);
    null_computed.op_constu(0);
    null_computed.op_deref_size(4);
    null_computed.op(gimli::DW_OP_stack_value);
    null_computed.op_piece(8);
    let mut null_computed_address = Expression::new();
    register_piece(&mut null_computed_address, ARG0, 8);
    null_computed_address.op_constu(0);
    null_computed_address.op_deref_size(4);
    null_computed_address.op_piece(8);
    let mut repeated_fault = Expression::new();
    register_piece(&mut repeated_fault, ARG0, 8);
    repeated_fault.op_breg(gimli::Register(ARG1), 0);
    repeated_fault.op_deref_size(4);
    repeated_fault.op_addr(Address::Constant(1));
    repeated_fault.op_deref_size(4);
    repeated_fault.op(gimli::DW_OP_plus);
    repeated_fault.op(gimli::DW_OP_stack_value);
    repeated_fault.op_piece(8);
    let mut read_address = Expression::new();
    read_address.op_reg(gimli::Register(ARG1));
    let mut missing = Expression::new();
    register_piece(&mut missing, ARG0, 8);
    missing.op_piece(8);
    let mut short = Expression::new();
    register_piece(&mut short, ARG0, 8);
    let mut simd = Expression::new();
    register_piece(&mut simd, SIMD0, 8);
    register_piece(&mut simd, ARG2, 8);
    let mut bits = Expression::new();
    bits.op_reg(gimli::Register(ARG0));
    bits.op_bit_piece(32, 0);
    for (name, ty, location) in [
        ("pair", pair, pair_location),
        ("array", array, array_location),
        ("mixed", mixed, mixed_location),
        ("scalar", unsigned, scalar_location),
        ("memory_scalar", unsigned, memory_scalar),
        ("signed_scalar", signed, signed_location),
        ("implicit", pair, implicit),
        ("implicit_holder", implicit_holder, implicit_field),
        ("padded_array", padded_array, padded_location),
        ("bad_read", mixed, bad_read),
        ("broken_scalar", unsigned, broken_scalar),
        ("zero_computed_scalar", unsigned, zero_computed_scalar),
        ("computed_fault", pair, computed_fault),
        ("computed_address_fault", pair, computed_address_fault),
        ("computed_ok", pair, computed_ok),
        ("null_computed", pair, null_computed),
        ("null_computed_address", pair, null_computed_address),
        ("repeated_fault", pair, repeated_fault),
        ("read_address", unsigned, read_address),
        ("missing", pair, missing),
        ("short", pair, short),
        ("simd", pair, simd),
        ("bits", signed, bits),
    ] {
        let variable = unit.add(function, gimli::DW_TAG_variable);
        unit.get_mut(variable).set(
            gimli::DW_AT_name,
            AttributeValue::String(name.as_bytes().to_vec()),
        );
        unit.get_mut(variable)
            .set(gimli::DW_AT_type, AttributeValue::UnitRef(ty));
        unit.get_mut(variable)
            .set(gimli::DW_AT_location, AttributeValue::Exprloc(location));
    }
    let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
    dwarf.write(&mut sections)?;
    let mut objcopy = Command::new("objcopy");
    sections.for_each(|id, data| -> anyhow::Result<()> {
        if !data.slice().is_empty() {
            let path = binary.with_extension(id.name());
            fs::write(&path, data.slice())?;
            objcopy
                .arg("--add-section")
                .arg(format!("{}={}", id.name(), path.display()));
        }
        Ok(())
    })?;
    run_command(objcopy.arg(binary))?;
    Ok(pc)
}

fn build_fixture() -> anyhow::Result<(tempfile::TempDir, std::path::PathBuf, u64)> {
    let dir = tempfile::Builder::new()
        .prefix("dwarf-pieces-")
        .tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"))?;
    let source = dir.path().join("probe.c");
    let assembly = dir.path().join("probe.S");
    let binary = dir.path().join("piece-probe");
    fs::write(
        &source,
        r#"
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
extern void piece_probe(uint64_t, void *, uint64_t);
int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    unsigned char *data = mmap(0, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (data == MAP_FAILED || mprotect(data + page, page, PROT_NONE)) return 1;
    data += page - 3;
    data[0] = 0xaa; data[1] = 0xbb; data[2] = 0xcc;
    for (;;) {
        piece_probe(UINT64_C(0xfeedface76543210), data, UINT64_C(0x0123456789abcdef));
        usleep(10000);
    }
}
"#,
    )?;
    fs::write(&assembly, ".text\n.globl piece_probe\n.type piece_probe, @function\npiece_probe:\nnop\nret\n.size piece_probe, .-piece_probe\n.section .note.GNU-stack,\"\",@progbits\n")?;
    if cfg!(target_arch = "aarch64") {
        fs::write(
            &assembly,
            fs::read_to_string(&assembly)?
                .replace("@function", "%function")
                .replace("@progbits", "%progbits"),
        )?;
    }
    run_command(
        Command::new("cc")
            .args(["-g0", "-O2", "-no-pie", "-o"])
            .arg(&binary)
            .arg(&source)
            .arg(&assembly),
    )?;
    let pc = add_piece_dwarf(&binary)?;
    Ok((dir, binary, pc))
}

#[tokio::test]
async fn test_dwarf_pieces_capture_register_memory_implicit_and_scalar_values() -> anyhow::Result<()>
{
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let target = TargetLauncher::binary(&binary).spawn().await?;
    let script = format!(
        r#"trace 0x{pc:x} {{
        print "PAIR:{{}}", pair;
        print "MIXED:{{}}", mixed;
        print "IMPLICIT:{{}}", implicit;
        print "SCALAR:{{}}:{{}}", scalar, scalar + 1;
        print "MEMORY_SCALAR:{{}}", memory_scalar;
        print "SIGNED:{{}}:{{}}", signed_scalar, signed_scalar / 2;
        if signed_scalar < 0 {{ print "SIGNED_NEGATIVE"; }}
        print "BAD:{{}}", bad_read;
        print "AFTER_BAD:{{}}", scalar;
    }}"#
    );
    let output = GhostscopeRunner::new()
        .with_target(&binary)
        .attach_to(&target)
        .with_script(&script)
        .timeout_secs(2)
        .run()
        .await;
    target.terminate().await?;
    let (exit_code, stdout, stderr) = output?;
    assert_eq!(exit_code, 0, "{stderr}\n{stdout}");
    // The fixture declares scalar as an eight-byte DW_ATE_unsigned value.
    let scalar = 0x89ab_cdef_7654_3210u64;
    for expected in [
        format!("first: {}", 0xfeed_face_7654_3210u64),
        format!("second: {}", 0x0123_4567_89ab_cdefu64),
        format!("middle: {}", 0x5544_3322_11cc_bbaau64),
        "IMPLICIT:PiecePair { first: 1, second: 2 }".to_string(),
        format!("SCALAR:{scalar}:{}", scalar + 1),
        format!("MEMORY_SCALAR:{}", 0xce76_5432_10cc_bbaau64),
        format!(
            "SIGNED:{}:{}",
            0xffcc_bbaau32 as i32,
            (0xffcc_bbaau32 as i32) / 2
        ),
        "SIGNED_NEGATIVE".to_string(),
        format!("AFTER_BAD:{scalar}"),
    ] {
        assert!(
            stdout.contains(&expected),
            "missing {expected:?}: {stderr}\n{stdout}"
        );
    }
    let bad_lines: Vec<_> = stdout
        .lines()
        .filter(|line| line.contains("BAD:") && !line.contains("AFTER_BAD:"))
        .collect();
    assert!(!bad_lines.is_empty(), "missing read-error output: {stdout}");
    assert!(
        bad_lines
            .iter()
            .all(|line| line.contains("memory read failed")),
        "read failure was hidden or overwritten: {bad_lines:?}"
    );
    assert!(
        bad_lines.iter().all(|line| line.contains("0x1")),
        "missing failing piece address: {bad_lines:?}"
    );
    Ok(())
}

#[tokio::test]
async fn test_dwarf_pieces_scalar_failure_does_not_return_partial_bytes() -> anyhow::Result<()> {
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let target = TargetLauncher::binary(&binary).spawn().await?;
    let output = GhostscopeRunner::new()
        .with_target(&binary)
        .attach_to(&target)
        .with_script(&format!(
            r#"trace 0x{pc:x} {{
            print "BROKEN_DIRECT:{{}}", broken_scalar;
            print "BROKEN_EXPR:{{}}", broken_scalar + 0;
            print "VALID_ZERO_DIRECT:{{}}", zero_computed_scalar;
            print "VALID_ZERO_FRAGMENT:{{}}", zero_computed_scalar + 0;
            print "HEALTHY_AFTER:{{}}", scalar;
        }}"#
        ))
        .timeout_secs(2)
        .run()
        .await;
    target.terminate().await?;
    let (exit_code, stdout, stderr) = output?;
    assert_eq!(exit_code, 0, "{stderr}\n{stdout}");
    assert!(
        stdout.contains("BROKEN_DIRECT:<unreadable: memory read failed; errno=-14; address=0x1>"),
        "{stdout}"
    );
    let expressions: Vec<_> = stdout
        .lines()
        .filter(|line| line.contains("BROKEN_EXPR:"))
        .collect();
    assert!(
        !expressions.is_empty(),
        "missing scalar expression output: {stdout}"
    );
    assert!(
        expressions
            .iter()
            .all(|line| line.trim() == "BROKEN_EXPR:0"),
        "partial scalar bytes escaped: {expressions:?}"
    );
    assert!(
        stdout.contains(&format!("VALID_ZERO_FRAGMENT:{}", 0x7654_3210u64)),
        "a successfully read zero fragment must preserve the other bytes: {stdout}"
    );
    assert!(
        stdout.contains(&format!("VALID_ZERO_DIRECT:{}", 0x7654_3210u64)),
        "a successfully read zero fragment must be printable: {stdout}"
    );
    assert!(
        stdout.contains(&format!("HEALTHY_AFTER:{}", 0x89ab_cdef_7654_3210u64)),
        "{stdout}"
    );
    Ok(())
}

#[tokio::test]
async fn test_dwarf_pieces_computed_failures_preserve_first_read_diagnostics() -> anyhow::Result<()>
{
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let target = TargetLauncher::binary(&binary).spawn().await?;
    let output = GhostscopeRunner::new()
        .with_target(&binary)
        .attach_to(&target)
        .with_script(&format!(
            r#"trace 0x{pc:x} {{
            print "FAULT_ADDRESS:{{:p}}", read_address;
            print "COMPUTED_FAULT:{{}}", computed_fault;
            print "ADDRESS_FAULT:{{}}", computed_address_fault;
            print "REPEATED_FAULT:{{}}", repeated_fault;
            print "COMPUTED_OK:{{}}", computed_ok;
            print "HEALTHY_AFTER:{{}}", scalar;
        }}"#
        ))
        .timeout_secs(2)
        .run()
        .await;
    target.terminate().await?;
    let (exit_code, stdout, stderr) = output?;
    assert_eq!(exit_code, 0, "{stderr}\n{stdout}");
    let address = regex::Regex::new(r"FAULT_ADDRESS:(0x[0-9a-f]+)")?
        .captures(&stdout)
        .context("missing fault address")?[1]
        .to_string();
    for marker in ["COMPUTED_FAULT:", "ADDRESS_FAULT:", "REPEATED_FAULT:"] {
        let lines: Vec<_> = stdout
            .lines()
            .filter(|line| line.contains(marker))
            .collect();
        assert!(!lines.is_empty(), "missing {marker}: {stdout}");
        let expected = format!("memory read failed; errno=-14; address={address}>");
        assert!(
            lines.iter().all(|line| line.contains(&expected)),
            "corrupted or overwritten read diagnostics: {lines:?}"
        );
    }
    assert!(
        stdout.contains(&format!(
            "COMPUTED_OK:PiecePair {{ first: {}, second: {} }}",
            0xfeed_face_7654_3210u64, 0xbbaau64
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("HEALTHY_AFTER:{}", 0x89ab_cdef_7654_3210u64)),
        "{stdout}"
    );
    Ok(())
}

#[tokio::test]
async fn test_dwarf_pieces_null_computed_failures_set_execution_status() -> anyhow::Result<()> {
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let target = TargetLauncher::binary(&binary).spawn().await?;
    let mut outputs = Vec::new();
    for (variable, include_success, expected_status) in [
        ("pair", false, 0u8),
        ("null_computed", false, 2),
        ("null_computed_address", false, 2),
        ("null_computed", true, 1),
        ("null_computed_address", true, 1),
    ] {
        let success = if include_success { "print pair;" } else { "" };
        let output = GhostscopeRunner::new()
            .with_target(&binary)
            .attach_to(&target)
            .with_script(&format!("trace 0x{pc:x} {{ print {variable}; {success} }}"))
            .with_cli_args([
                "--script-output",
                "jsonl",
                "--no-status",
                "--debuginfod",
                "off",
            ])
            .timeout_secs(1)
            .run()
            .await;
        outputs.push((variable, include_success, expected_status, output));
    }
    target.terminate().await?;

    for (variable, include_success, expected_status, output) in outputs {
        let (code, stdout, stderr) = output?;
        assert_eq!(code, 0, "{variable}: {stderr}\n{stdout}");
        assert!(!stdout.is_empty(), "missing {variable} events: {stderr}");
        for line in stdout.lines() {
            let event: serde_json::Value = serde_json::from_str(line)?;
            assert_eq!(
                event["execution_status"], expected_status,
                "incorrect execution status for {variable}, include_success={include_success}: {event}"
            );
            let items = event["items"].as_array().context("missing event items")?;
            let rendered: Vec<_> = items
                .iter()
                .filter_map(|item| {
                    item["formatted_value"]
                        .as_str()
                        .or_else(|| item["content"].as_str())
                })
                .collect();
            if variable != "pair" {
                assert!(
                    rendered
                        .iter()
                        .any(|value| value.contains("null pointer dereference")),
                    "missing NULL dereference diagnostic: {event}"
                );
            }
            if include_success || variable == "pair" {
                assert!(
                    rendered.iter().any(|value| value.contains("PiecePair")),
                    "missing successful value: {event}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_dwarf_pieces_project_fields_arrays_and_missing_members() -> anyhow::Result<()> {
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let target = TargetLauncher::binary(&binary).spawn().await?;
    let script = format!(
        r#"trace 0x{pc:x} {{
        print "MISSING:{{}}", missing;
        print "FIRST:{{}}", missing.first;
        print "ABSENT:{{}}", missing.second;
        print "ARRAY:{{}}:{{}}:{{}}:{{}}", array[0], array[1], array[2], array[3];
        if mixed.middle == 0x5544332211ccbbaa {{ print "CROSS_PIECE_FIELD_OK"; }}
        if mixed.last == 0x0123456789abcdef {{ print "LAST_FIELD_OK"; }}
        if array[1] < 0 {{ print "SIGNED_ARRAY_OK"; }}
    }}"#
    );
    let result = GhostscopeRunner::new()
        .with_target(&binary)
        .attach_to(&target)
        .with_script(&script)
        .timeout_secs(2)
        .run()
        .await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr}\n{stdout}");
    for expected in [
        "MISSING:PiecePair".to_owned(),
        "second: <unavailable: optimized out>".to_owned(),
        format!("FIRST:{}", 0xfeedface76543210u64),
        "ABSENT:<unavailable: optimized out>".to_owned(),
        format!(
            "ARRAY:{}:{}:{}:{}",
            0x76543210i32, 0xfeedfaceu32 as i32, 0x89abcdefu32 as i32, 0x01234567i32
        ),
        "CROSS_PIECE_FIELD_OK".to_owned(),
        "LAST_FIELD_OK".to_owned(),
        "SIGNED_ARRAY_OK".to_owned(),
    ] {
        assert!(
            stdout.contains(&expected),
            "missing {expected:?}: {stderr}\n{stdout}"
        );
    }
    assert!(!stdout.contains("ExprError"), "{stdout}");
    Ok(())
}

#[tokio::test]
async fn test_dwarf_pieces_capture_large_implicit_fields_and_padded_arrays() -> anyhow::Result<()> {
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let target = TargetLauncher::binary(&binary).spawn().await?;
    let output = GhostscopeRunner::new()
        .with_target(&binary)
        .attach_to(&target)
        .with_script(&format!(
            r#"trace 0x{pc:x} {{
            print "LARGE_FIELD:{{}}", implicit_holder.values;
            print "LAST_ELEMENT:{{}}", implicit_holder.values[3];
            print "PADDED_ARRAY:{{}}", padded_array;
            print "PADDED_ELEMENT:{{}}", padded_array[1];
        }}"#
        ))
        .timeout_secs(2)
        .run()
        .await;
    target.terminate().await?;
    let (code, stdout, stderr) = output?;
    assert_eq!(code, 0, "{stderr}\n{stdout}");
    for expected in [
        "LARGE_FIELD:[11, 22, 33, 44]".to_owned(),
        "LAST_ELEMENT:44".to_owned(),
        format!(
            "PADDED_ARRAY:[Padded {{ value: {} }}, Padded {{ value: {} }}]",
            0x7654_3210i32, 0x89ab_cdefu32 as i32
        ),
        format!(
            "PADDED_ELEMENT:Padded {{ value: {} }}",
            0x89ab_cdefu32 as i32
        ),
    ] {
        assert!(
            stdout.contains(&expected),
            "missing {expected:?}: {stderr}\n{stdout}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_dwarf_pieces_reject_short_simd_and_bit_pieces() -> anyhow::Result<()> {
    init();
    let (_dir, binary, pc) = build_fixture()?;
    let analyzer = ghostscope_dwarf::DwarfAnalyzer::from_exec_path(&binary).await?;
    for (variable, expected) in [
        ("short", "cover 8 of 16"),
        ("simd", "SIMD/FP register"),
        ("bits", "DW_OP_bit_piece"),
    ] {
        let result = ghostscope_compiler::compile_script(
            &format!("trace 0x{pc:x} {{ print {variable}; }}"),
            &analyzer,
            None,
            Some(1),
            &ghostscope_compiler::CompileOptions::default(),
        );
        let message = match result {
            Err(error) => error.user_message().into_owned(),
            Ok(result) => {
                assert!(
                    result.uprobe_configs.is_empty(),
                    "unsupported piece produced a probe: {result:?}"
                );
                result
                    .failed_targets
                    .iter()
                    .map(|failure| failure.error_message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        };
        assert!(message.contains(expected), "{variable}: {message}");
    }
    let result = ghostscope_compiler::compile_script(
        &format!("trace 0x{pc:x} {{ print pair; }}"),
        &analyzer,
        None,
        Some(1),
        &ghostscope_compiler::CompileOptions {
            mem_dump_cap: 8,
            ..Default::default()
        },
    );
    let message = match result {
        Err(error) => error.user_message().into_owned(),
        Ok(result) => {
            assert!(
                result.uprobe_configs.is_empty(),
                "over-budget piece produced a probe: {result:?}"
            );
            result
                .failed_targets
                .iter()
                .map(|failure| failure.error_message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        }
    };
    assert!(message.contains("exceeding ebpf.mem_dump_cap"), "{message}");
    Ok(())
}
