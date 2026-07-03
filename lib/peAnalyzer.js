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

function decodeCharacteristics(flags) {
  return SECTION_FLAGS.filter(f => (flags & f.mask) !== 0).map(f => f.label);
}

function readSectionName(buffer, offset) {
  const raw = buffer.subarray(offset, offset + 8);
  const nullIdx = raw.indexOf(0);
  return (nullIdx === -1 ? raw : raw.subarray(0, nullIdx)).toString('ascii');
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
  for (let i = 0; i < numberOfSections; i++) {
    const secOffset = sectionTableOffset + i * 40;
    if (secOffset + 40 > buffer.length) break;
    const name = readSectionName(buffer, secOffset);
    const virtualSize = buffer.readUInt32LE(secOffset + 8);
    const virtualAddress = buffer.readUInt32LE(secOffset + 12);
    const sizeOfRawData = buffer.readUInt32LE(secOffset + 16);
    const pointerToRawData = buffer.readUInt32LE(secOffset + 20);
    const characteristics = buffer.readUInt32LE(secOffset + 36);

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

  return {
    machine: MACHINE_TYPES[machine] || `Unknown (0x${machine.toString(16)})`,
    numberOfSections,
    timeDateStamp: timeDateStamp > 0 ? new Date(timeDateStamp * 1000).toISOString() : null,
    magic: magic === 0x20b ? 'PE32+' : magic === 0x10b ? 'PE32' : `Unknown (0x${(magic || 0).toString(16)})`,
    addressOfEntryPoint: addressOfEntryPoint !== null ? `0x${addressOfEntryPoint.toString(16)}` : null,
    imageBase: imageBase !== null ? `0x${BigInt(imageBase).toString(16)}` : null,
    sizeOfImage,
    sections
  };
}

module.exports = { parsePE };
