const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parsePE } = require('../../lib/peAnalyzer');

function buildSyntheticPE() {
  const dosHeader = Buffer.alloc(64);
  dosHeader.write('MZ', 0, 'ascii');
  dosHeader.writeUInt32LE(64, 0x3c); // e_lfanew

  const peSig = Buffer.from([0x50, 0x45, 0, 0]);

  const fileHeader = Buffer.alloc(20);
  fileHeader.writeUInt16LE(0x14c, 0); // machine: x86
  fileHeader.writeUInt16LE(1, 2); // numberOfSections
  fileHeader.writeUInt32LE(1600000000, 4); // timestamp
  fileHeader.writeUInt16LE(224, 16); // sizeOfOptionalHeader

  const optHeader = Buffer.alloc(224);
  optHeader.writeUInt16LE(0x10b, 0); // PE32 magic
  optHeader.writeUInt32LE(0x1000, 16); // entry point
  optHeader.writeUInt32LE(0x400000, 28); // image base
  optHeader.writeUInt32LE(0x5000, 56); // size of image

  const sectionHeaderOffset = 64 + 4 + 20 + 224;
  const rawDataOffset = sectionHeaderOffset + 40;
  const sectionData = Buffer.alloc(256, 0x90);

  const sectionHeader = Buffer.alloc(40);
  sectionHeader.write('.text', 0, 'ascii');
  sectionHeader.writeUInt32LE(sectionData.length, 8); // virtualSize
  sectionHeader.writeUInt32LE(0x1000, 12); // virtualAddress
  sectionHeader.writeUInt32LE(sectionData.length, 16); // sizeOfRawData
  sectionHeader.writeUInt32LE(rawDataOffset, 20); // pointerToRawData
  sectionHeader.writeUInt32LE(0x60000020, 36); // CODE | EXECUTE | READ

  return Buffer.concat([dosHeader, peSig, fileHeader, optHeader, sectionHeader, sectionData], rawDataOffset + sectionData.length);
}

test('valid synthetic PE parses correctly', () => {
  const pe = parsePE(buildSyntheticPE());
  assert.ok(pe);
  assert.equal(pe.machine, 'x86 (32-bit)');
  assert.equal(pe.magic, 'PE32');
  assert.equal(pe.numberOfSections, 1);
  assert.equal(pe.sections.length, 1);
  assert.equal(pe.sections[0].name, '.text');
  assert.deepEqual(pe.sections[0].characteristics.sort(), ['CODE', 'EXECUTE', 'READ'].sort());
});

test('non-PE buffer returns null', () => {
  assert.equal(parsePE(Buffer.from('%PDF-1.4 not a pe file')), null);
});

test('truncated/malformed buffer does not throw and returns null', () => {
  assert.doesNotThrow(() => parsePE(Buffer.from([0x4d, 0x5a, 0x01])));
  assert.equal(parsePE(Buffer.from([0x4d, 0x5a, 0x01])), null);
});

test('empty buffer returns null', () => {
  assert.equal(parsePE(Buffer.alloc(0)), null);
});

test('PE with no Security data directory reports no embedded signature', () => {
  const pe = parsePE(buildSyntheticPE());
  assert.equal(pe.hasEmbeddedSignature, false);
});

test('PE with a nonzero Security data directory reports an embedded signature', () => {
  // Security directory = data directory index 4 -> offset 96 + 4*8 = 128 within the optional header
  const dosHeader = Buffer.alloc(64);
  dosHeader.write('MZ', 0, 'ascii');
  dosHeader.writeUInt32LE(64, 0x3c);
  const peSig = Buffer.from([0x50, 0x45, 0, 0]);
  const fileHeader = Buffer.alloc(20);
  fileHeader.writeUInt16LE(0x14c, 0);
  fileHeader.writeUInt16LE(224, 16);
  const optHeader = Buffer.alloc(224);
  optHeader.writeUInt16LE(0x10b, 0);
  optHeader.writeUInt32LE(16, 92); // NumberOfRvaAndSizes
  optHeader.writeUInt32LE(0x5000, 128); // Security dir VirtualAddress (unused for presence check)
  optHeader.writeUInt32LE(600, 132); // Security dir Size > 0
  const buffer = Buffer.concat([dosHeader, peSig, fileHeader, optHeader]);

  const pe = parsePE(buffer);
  assert.equal(pe.hasEmbeddedSignature, true);
});

test('PE with no Import data directory has an empty imports list', () => {
  const pe = parsePE(buildSyntheticPE());
  assert.deepEqual(pe.imports, []);
});

function buildSyntheticPEWithImports() {
  const dosHeader = Buffer.alloc(64);
  dosHeader.write('MZ', 0, 'ascii');
  dosHeader.writeUInt32LE(64, 0x3c);

  const peSig = Buffer.from([0x50, 0x45, 0, 0]);

  const fileHeader = Buffer.alloc(20);
  fileHeader.writeUInt16LE(0x14c, 0);
  fileHeader.writeUInt16LE(1, 2); // 1 section
  fileHeader.writeUInt32LE(1600000000, 4);
  fileHeader.writeUInt16LE(224, 16);

  const optHeader = Buffer.alloc(224);
  optHeader.writeUInt16LE(0x10b, 0);
  optHeader.writeUInt32LE(0x1000, 16);
  optHeader.writeUInt32LE(0x400000, 28);
  optHeader.writeUInt32LE(0x5000, 56);
  optHeader.writeUInt32LE(16, 92); // NumberOfRvaAndSizes
  const importDirVA = 0x2000;
  optHeader.writeUInt32LE(importDirVA, 96 + 1 * 8); // Import directory = index 1
  optHeader.writeUInt32LE(200, 96 + 1 * 8 + 4);

  const sectionHeaderOffset = 64 + 4 + 20 + 224;
  const rawDataOffset = sectionHeaderOffset + 40;
  const sectionVA = 0x2000;
  const descOff = 0x00;
  const thunkOff = 0x28;
  const dllNameOff = 0x34;
  const ibn1Off = 0x41;
  const ibn2Off = ibn1Off + 2 + 'CreateRemoteThread'.length + 1;

  const section = Buffer.alloc(512);
  section.writeUInt32LE(sectionVA + thunkOff, descOff); // OriginalFirstThunk
  section.writeUInt32LE(sectionVA + dllNameOff, descOff + 12); // Name RVA
  section.writeUInt32LE(sectionVA + thunkOff, descOff + 16); // FirstThunk

  section.writeUInt32LE(sectionVA + ibn1Off, thunkOff);
  section.writeUInt32LE(sectionVA + ibn2Off, thunkOff + 4);
  section.writeUInt32LE(0, thunkOff + 8);

  section.write('KERNEL32.DLL\0', dllNameOff, 'ascii');
  section.writeUInt16LE(0, ibn1Off);
  section.write('CreateRemoteThread\0', ibn1Off + 2, 'ascii');
  section.writeUInt16LE(0, ibn2Off);
  section.write('GetProcAddress\0', ibn2Off + 2, 'ascii');

  const sectionHeader = Buffer.alloc(40);
  sectionHeader.write('.idata', 0, 'ascii');
  sectionHeader.writeUInt32LE(section.length, 8);
  sectionHeader.writeUInt32LE(sectionVA, 12);
  sectionHeader.writeUInt32LE(section.length, 16);
  sectionHeader.writeUInt32LE(rawDataOffset, 20);
  sectionHeader.writeUInt32LE(0x40000040, 36);

  return Buffer.concat([dosHeader, peSig, fileHeader, optHeader, sectionHeader, section], rawDataOffset + section.length);
}

test('real import table parses DLL and function names, including a known-suspicious API', () => {
  const pe = parsePE(buildSyntheticPEWithImports());
  assert.equal(pe.imports.length, 1);
  assert.equal(pe.imports[0].dll, 'KERNEL32.DLL');
  assert.deepEqual(pe.imports[0].functions, ['CreateRemoteThread', 'GetProcAddress']);
});
