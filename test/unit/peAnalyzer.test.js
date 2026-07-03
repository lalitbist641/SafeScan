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
