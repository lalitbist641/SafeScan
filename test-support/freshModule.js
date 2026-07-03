function freshRequire(absolutePath) {
  delete require.cache[absolutePath];
  return require(absolutePath);
}

module.exports = { freshRequire };
