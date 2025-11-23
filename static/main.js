async function fetchStats(){
  const res = await fetch('/stats');
  return res.json();
}

async function fetchAlerts(){
  const res = await fetch('/alerts');
  return res.json();
}

function renderSummary(s){
  const el = document.getElementById('summary-stats');
  el.innerHTML = `
    <p>Total packets captured: <strong>${s.total_packets}</strong></p>
    <p>Total alerts detected: <strong>${s.total_alerts}</strong></p>
  `;
}

function renderAlerts(list){
  const container = document.getElementById('alerts');
  container.innerHTML = '';
  if(list.length === 0){
    container.innerHTML = '<p>No alerts detected yet.</p>';
    return;
  }
  list.slice(0,50).forEach(a => {
    const div = document.createElement('div');
    div.className = 'alert-item';
    div.innerHTML = `
      <div class="alert-time">${a.time}</div>
      <div><strong>${a.src}</strong> → <strong>${a.dst}</strong> [${a.protocol}]</div>
      <div>Length: ${a.length} • ${a.reason}</div>
    `;
    container.appendChild(div);
  });
}

let chart;
async function update(){
  const [s, a] = await Promise.all([fetchStats(), fetchAlerts()]);
  renderSummary(s);
  renderAlerts(a);

  const ctx = document.getElementById('chartCanvas').getContext('2d');
  const data = {
    labels: ['Captured', 'Alerts'],
    datasets: [{
      label: 'count',
      data: [s.total_packets, s.total_alerts]
    }]
  };
  if(chart) { chart.data = data; chart.update(); }
  else { chart = new Chart(ctx, { type: 'bar', data: data, options: { responsive: true } }); }
}

update();
setInterval(update, 3000);
