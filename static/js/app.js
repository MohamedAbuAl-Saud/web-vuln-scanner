(function () {
  var panel = document.getElementById('scan-progress');
  if (!panel || panel.dataset.status !== 'running') {
    return;
  }

  var scanId = panel.dataset.scanId;
  var bar = document.getElementById('progress-bar');
  var percent = document.getElementById('progress-value');
  var phaseLabel = document.getElementById('phase-label');
  var statusText = document.getElementById('status-text');
  var statPages = document.getElementById('stat-pages');
  var statPoints = document.getElementById('stat-points');
  var statFindings = document.getElementById('stat-findings');
  var liveList = document.getElementById('live-list');
  var steps = document.querySelectorAll('#stepper .step');
  var order = ['connecting', 'crawling', 'testing', 'analysing', 'done'];

  var setSteps = function (phase) {
    var index = order.indexOf(phase);
    for (var i = 0; i < steps.length; i += 1) {
      steps[i].classList.remove('done', 'current');
      if (index > -1 && i < index) {
        steps[i].classList.add('done');
      }
      if (order[i] === phase) {
        steps[i].classList.add('current');
      }
    }
  };

  var renderFindings = function (items) {
    if (!items || !items.length) {
      return;
    }
    liveList.innerHTML = '';
    items.forEach(function (item) {
      var row = document.createElement('div');
      row.className = 'live-item';
      var badge = document.createElement('span');
      badge.className = 'badge sev-' + String(item.severity).toLowerCase();
      badge.textContent = item.severity;
      var name = document.createElement('span');
      name.className = 'name';
      name.textContent = item.title;
      row.appendChild(badge);
      row.appendChild(name);
      liveList.appendChild(row);
    });
  };

  var poll = function () {
    fetch('/api/scan/' + scanId, { headers: { 'Accept': 'application/json' } })
      .then(function (response) { return response.json(); })
      .then(function (data) {
        if (data.error) {
          return;
        }
        bar.style.width = data.progress + '%';
        percent.textContent = data.progress;
        phaseLabel.textContent = data.phase.charAt(0).toUpperCase() + data.phase.slice(1);
        statPages.textContent = data.pages_crawled;
        statPoints.textContent = data.points_tested;
        statFindings.textContent = data.findings;
        setSteps(data.phase);
        renderFindings(data.recent);
        if (data.status === 'done' || data.status === 'failed') {
          statusText.textContent = data.status === 'done' ? 'Completed' : 'Failed';
          window.location.reload();
          return;
        }
        window.setTimeout(poll, 1200);
      })
      .catch(function () { window.setTimeout(poll, 2500); });
  };

  window.setTimeout(poll, 700);
})();
