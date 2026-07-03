const { shannonEntropy, classifyEntropy } = require('./entropyAnalyzer');

const MACHINE_TYPES = {
  0x14c: 'x86 (32-bit)',
  0x8664: 'x64 (64-bit)',
  0x1c0: 'ARM',
  0xaa64: 'ARM64'
};

const SECTION_FLAGS = [
  { mask: 0x00000020, label: 'CODE' },
  { mask: 0x00000040, label: 'INITIALIZED_DATA' },
  { mask: 0x00000080, label: 'UNINITIALIZED_DATA' },
  { mask: 0x20000000, label: 'EXECUTE' },
  { mask: 0x40000000, label: 'READ' },
  { mask: 0x80000000, label: 'WRITE' }
];

// Data directory indexes we care about (there are 16 total in IMAGE_OPTIONAL_HEADER)
const DIRECTORY_IMPORT = 1;
const DIRECTORY_SECURITY = 4;
const MAX_IMPORT_DLLS = 50;
const MAX_IMPORT_FUNCTIONS = 200;

function decodeCharacteristics(flags) {
  return SECTION_FLAGS.filter(f => (flags & f.mask) !== 0).map(f => f.label);
}

function readSectionName(buffer, offset) {
  const raw = buffer.subarray(offset, offset + 8);
  const nullIdx = raw.indexOf(0);
  return (nullIdx === -1 ? raw : raw.subarray(0, nullIdx)).toString('ascii');
}

function readCString(buffer, offset, maxLen = 256) {
  if (offset === null || offset < 0 || offset >= buffer.length) return null;
  const end = Math.min(offset + maxLen, buffer.length);
  const slice = buffer.subarray(offset, end);
  const nullIdx = slice.indexOf(0);
  const raw = nullIdx === -1 ? slice : slice.subarray(0, nullIdx);
  return raw.length > 0 ? raw.toString('ascii') : null;
}

function getDataDirectory(buffer, optionalHeaderOffset, sizeOfOptionalHeader, magic, index) {
  const dataDirBase = magic === 0x20b ? 112 : 96;
  if (dataDirBase + (index + 1) * 8 > sizeOfOptionalHeader) return null;
  const entryOffset = optionalHeaderOffset + dataDirBase + index * 8;
  if (entryOffset + 8 > buffer.length) return null;
  const virtualAddress = buffer.readUInt32LE(entryOffset);
  const size = buffer.readUInt32LE(entryOffset + 4);
  return { virtualAddress, size };
}

function rvaToOffset(rva, rawSections) {
  for (const s of rawSections) {
    const span = Math.max(s.virtualSize, s.sizeOfRawData);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      return s.pointerToRawData + (rva - s.virtualAddress);
    }
  }
  return null;
}

// Real Import Address Table parse: walks IMAGE_IMPORT_DESCRIPTOR entries, then each
// DLL's thunk array, to recover actually-imported DLL/function names. More reliable
// than string-scanning since a real import can't be a coincidental text match.
function parseImports(buffer, rawSections, importDir, magic) {
  const imports = [];
  if (!importDir || importDir.virtualAddress === 0 || importDir.size === 0) return imports;

  const descBase = rvaToOffset(importDir.virtualAddress, rawSections);
  if (descBase === null) return imports;

  const thunkSize = magic === 0x20b ? 8 : 4;
  const ordinalFlag64 = 0x8000000000000000n;
  const ordinalFlag32 = 0x80000000;

  let totalFunctions = 0;

  for (let i = 0; i < MAX_IMPORT_DLLS; i++) {
    const entryOffset = descBase + i * 20;
    if (entryOffset + 20 > buffer.length) break;

    const originalFirstThunk = buffer.readUInt32LE(entryOffset);
    const nameRva = buffer.readUInt32LE(entryOffset + 12);
    const firstThunk = buffer.readUInt32LE(entryOffset + 16);

    if (originalFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break; // end of table

    const dllName = readCString(buffer, rvaToOffset(nameRva, rawSections));
    if (!dllName) continue;

    const thunkRva = originalFirstThunk !== 0 ? originalFirstThunk : firstThunk;
    const thunkTableOffset = rvaToOffset(thunkRva, rawSections);
    const functions = [];

    if (thunkTableOffset !== null) {
      for (let j = 0; totalFunctions < MAX_IMPORT_FUNCTIONS; j++) {
        const tOffset = thunkTableOffset + j * thunkSize;
        if (tOffset + thunkSize > buffer.length) break;

        let isOrdinal, ibnRva;
        if (magic === 0x20b) {
          const thunkValue = buffer.readBigUInt64LE(tOffset);
          if (thunkValue === 0n) break;
          isOrdinal = (thunkValue & ordinalFlag64) !== 0n;
          ibnRva = Number(thunkValue & 0x7fffffffn);
        } else {
          const thunkValue = buffer.readUInt32LE(tOffset);
          if (thunkValue === 0) break;
          isOrdinal = (thunkValue & ordinalFlag32) !== 0;
          ibnRva = thunkValue & 0x7fffffff;
        }

        if (isOrdinal) continue; // imported by ordinal only, no name to recover

        // IMAGE_IMPORT_BY_NAME = Hint(2 bytes) + null-terminated function name
        const funcName = readCString(buffer, (() => {
          const off = rvaToOffset(ibnRva, rawSections);
          return off === null ? null : off + 2;
        })());
        if (funcName) {
          functions.push(funcName);
          totalFunctions++;
        }
      }
    }

    imports.push({ dll: dllName, functions });
  }

  return imports;
}

function parsePE(buffer) {
  if (!buffer || buffer.length < 0x40) return null;
  if (buffer[0] !== 0x4d || buffer[1] !== 0x5a) return null; // 'MZ'

  const eLfanew = buffer.readUInt32LE(0x3c);
  if (eLfanew + 24 > buffer.length) return null;
  if (buffer.readUInt32LE(eLfanew) !== 0x00004550) return null; // 'PE\0\0'

  const fileHeaderOffset = eLfanew + 4;
  const machine = buffer.readUInt16LE(fileHeaderOffset);
  const numberOfSections = buffer.readUInt16LE(fileHeaderOffset + 2);
  const timeDateStamp = buffer.readUInt32LE(fileHeaderOffset + 4);
  const sizeOfOptionalHeader = buffer.readUInt16LE(fileHeaderOffset + 16);

  const optionalHeaderOffset = fileHeaderOffset + 20;
  let magic = null;
  let addressOfEntryPoint = null;
  let imageBase = null;
  let sizeOfImage = null;

  if (sizeOfOptionalHeader >= 2 && optionalHeaderOffset + 2 <= buffer.length) {
    magic = buffer.readUInt16LE(optionalHeaderOffset);
    if (optionalHeaderOffset + 24 <= buffer.length) {
      addressOfEntryPoint = buffer.readUInt32LE(optionalHeaderOffset + 16);
    }
    if (magic === 0x20b && optionalHeaderOffset + 32 <= buffer.length) {
      imageBase = buffer.readBigUInt64LE(optionalHeaderOffset + 24).toString();
    } else if (magic === 0x10b && optionalHeaderOffset + 32 <= buffer.length) {
      imageBase = buffer.readUInt32LE(optionalHeaderOffset + 28).toString();
    }
    if (optionalHeaderOffset + 60 <= buffer.length) {
      sizeOfImage = buffer.readUInt32LE(optionalHeaderOffset + 56);
    }
  }

  const sectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader;
  const sections = [];
  const rawSections = [];
  for (let i = 0; i < numberOfSections; i++) {
    const secOffset = sectionTableOffset + i * 40;
    if (secOffset + 40 > buffer.length) break;
    const name = readSectionName(buffer, secOffset);
    const virtualSize = buffer.readUInt32LE(secOffset + 8);
    const virtualAddress = buffer.readUInt32LE(secOffset + 12);
    const sizeOfRawData = buffer.readUInt32LE(secOffset + 16);
    const pointerToRawData = buffer.readUInt32LE(secOffset + 20);
    const characteristics = buffer.readUInt32LE(secOffset + 36);

    rawSections.push({ virtualAddress, virtualSize, sizeOfRawData, pointerToRawData });

    let entropy = null;
    let level = null;
    if (sizeOfRawData > 0 && pointerToRawData + sizeOfRawData <= buffer.length) {
      const sectionData = buffer.subarray(pointerToRawData, pointerToRawData + sizeOfRawData);
      entropy = Math.round(shannonEntropy(sectionData) * 100) / 100;
      level = classifyEntropy(entropy);
    }

    sections.push({
      name: name || `section_${i}`,
      virtualAddress,
      virtualSize,
      sizeOfRawData,
      characteristics: decodeCharacteristics(characteristics),
      entropy,
      level
    });
  }

  let hasEmbeddedSignature = false;
  let imports = [];
  if (magic === 0x10b || magic === 0x20b) {
    const securityDir = getDataDirectory(buffer, optionalHeaderOffset, sizeOfOptionalHeader, magic, DIRECTORY_SECURITY);
    hasEmbeddedSignature = !!securityDir && securityDir.size > 0;

    const importDir = getDataDirectory(buffer, optionalHeaderOffset, sizeOfOptionalHeader, magic, DIRECTORY_IMPORT);
    imports = parseImports(buffer, rawSections, importDir, magic);
  }

  return {
    machine: MACHINE_TYPES[machine] || `Unknown (0x${machine.toString(16)})`,
    numberOfSections,
    timeDateStamp: timeDateStamp > 0 ? new Date(timeDateStamp * 1000).toISOString() : null,
    magic: magic === 0x20b ? 'PE32+' : magic === 0x10b ? 'PE32' : `Unknown (0x${(magic || 0).toString(16)})`,
    addressOfEntryPoint: addressOfEntryPoint !== null ? `0x${addressOfEntryPoint.toString(16)}` : null,
    imageBase: imageBase !== null ? `0x${BigInt(imageBase).toString(16)}` : null,
    sizeOfImage,
    hasEmbeddedSignature,
    imports,
    sections
  };
}

module.exports = { parsePE };
