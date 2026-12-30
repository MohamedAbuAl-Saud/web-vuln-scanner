(function () {
  var panel = document.getElementById('scan-progress');
  if (panel && panel.dataset.status === 'running') {
    var scanId = panel.dataset.scanId;
    var bar = document.getElementById('progress-bar');
    var phaseLabel = document.getElementById('phase-label');
    var progressValue = document.getElementById('progress-value');
    var statPages = document.getElementById('stat-pages');
    var statPoints = document.getElementById('stat-points');
    var statFindings = document.getElementById('stat-findings');

    var poll = function () {
      fetch('/api/scan/' + scanId, { headers: { 'Accept': 'application/json' } })
        .then(function (response) { return response.json(); })
        .then(function (data) {
          if (data.error) { return; }
          bar.style.width = data.progress + '%';
          progressValue.textContent = data.progress + '%';
          phaseLabel.textContent = data.phase.charAt(0).toUpperCase() + data.phase.slice(1);
          statPages.textContent = data.pages_crawled;
          statPoints.textContent = data.points_tested;
          statFindings.textContent = data.findings;
          if (data.status === 'done' || data.status === 'failed') {
            window.location.reload();
            return;
          }
          window.setTimeout(poll, 1200);
        })
        .catch(function () { window.setTimeout(poll, 2500); });
    };
    window.setTimeout(poll, 900);
  }
})();
