const SafeScanViews = (() => {
  let expertMode = false;

  function isExpert() {
    return expertMode;
  }

  function setExpert(value) {
    expertMode = value;
    document.getElementById('normalView').hidden = expertMode;
    document.getElementById('expertView').hidden = !expertMode;
  }

  function init() {
    const toggle = document.getElementById('expertToggle');
    toggle.addEventListener('change', () => setExpert(toggle.checked));
    setExpert(false);
  }

  return { init, isExpert, setExpert };
})();
