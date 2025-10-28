<?php
// analyze.php
require_once 'utils.php';
require_once 'ml_infer.php';

function safe($s) { return htmlspecialchars($s); }

$uploaded = $_FILES['uploadfile'] ?? null;
$raw_eml = $_POST['raw_eml'] ?? '';
$sender = trim($_POST['sender'] ?? '');
$replyto = trim($_POST['replyto'] ?? '');
$subject = trim($_POST['subject'] ?? '');

$results = [];
$warnings = [];
$keyword_counts = [];
$total_phishing = 0;
$total_benign = 0;

if ($uploaded && $uploaded['tmp_name'] && is_uploaded_file($uploaded['tmp_name'])) {
    $name = $uploaded['name'];
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    $content = file_get_contents($uploaded['tmp_name']);

    if ($ext === 'eml' || $ext === 'txt') {
        $parsed = parse_eml($content);
        $hdrs = $parsed['headers'];
        $auto_sender = $sender ?: ($hdrs['from'] ?? '');
        $auto_replyto = $replyto ?: ($hdrs['reply-to'] ?? ($hdrs['replyto'] ?? ''));
        $auto_subject = $subject ?: ($hdrs['subject'] ?? '');
        $analysis = analyze_email_rule_based($auto_sender, $auto_replyto, $auto_subject, $parsed['body']);
        $analysis['ml_prob'] = ml_infer($parsed['body'], $analysis['score']);
        $results[] = ['filename'=>$name,'analysis'=>$analysis];
    } else {
        $warnings[] = "Unsupported file type. Use .eml or .csv";
    }
} else {
    if (trim($raw_eml) !== '') {
        $parsed = parse_eml($raw_eml);
        $hdrs = $parsed['headers'];
        $auto_sender = $sender ?: ($hdrs['from'] ?? '');
        $auto_replyto = $replyto ?: ($hdrs['reply-to'] ?? ($hdrs['replyto'] ?? ''));
        $auto_subject = $subject ?: ($hdrs['subject'] ?? '');
        $analysis = analyze_email_rule_based($auto_sender, $auto_replyto, $auto_subject, $parsed['body']);
        $analysis['ml_prob'] = ml_infer($parsed['body'], $analysis['score']);
        $results[] = ['filename'=>'pasted input','analysis'=>$analysis];
    } else {
        $warnings[] = "No input provided.";
    }
}

foreach ($results as $res) {
    $score = $res['analysis']['score'];
    if ($score >= 3) $total_phishing++; else $total_benign++;

    foreach ($res['analysis']['reasons'] as $reason) {
        if (preg_match('/keyword:? \'?([a-zA-Z]+)/i', $reason, $match)) {
            $kw = strtolower($match[1]);
            if (!isset($keyword_counts[$kw])) $keyword_counts[$kw] = 0;
            $keyword_counts[$kw]++;
        }
    }
}

arsort($keyword_counts);
$top_keywords = array_slice($keyword_counts, 0, 5, true);
?>
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Phishing Detection Results</title>
  <link rel="stylesheet" href="style.css">
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    body { background:#f9fafb; font-family:"Segoe UI",sans-serif; }
    .container { background:#fff; border-radius:16px; box-shadow:0 4px 20px rgba(0,0,0,0.08); max-width:900px; margin:40px auto; padding:30px; }
    .chart-wrapper { display:flex; flex-wrap:wrap; justify-content:center; gap:20px; margin-top:30px; }
    .chart-card { width:320px; height:220px; background:#fefefe; border-radius:14px; box-shadow:0 4px 12px rgba(0,0,0,0.05); padding:15px; }
    .good { color:#22c55e; font-weight:bold; }
    .bad { color:#ef4444; font-weight:bold; }
  </style>
</head>
<body>
<div class="container">
  <h1>Phishing Detection Results</h1>
  <a href="index.php">← Back</a>

  <?php foreach ($results as $res): 
    $analysis = $res['analysis']; ?>
    <hr>
    <h3><?= safe($res['filename']) ?></h3>
    <p><strong>Rule-based Score:</strong> <?= safe($analysis['score']) ?></p>
    <p><strong>ML Probability:</strong> <?= safe($analysis['ml_prob']) ?></p>
    <p><strong>Classification:</strong> <?= ($analysis['score']>=3 || $analysis['ml_prob']>=0.6) ? "<span class='bad'>⚠️ Phishing</span>" : "<span class='good'>✅ Benign</span>"; ?></p>
    <p><strong>Triggered Rules:</strong></p>
    <ul><?php foreach ($analysis['reasons'] as $r) echo "<li>".safe($r)."</li>"; ?></ul>
  <?php endforeach; ?>

  <hr><h2>📊 Visualization Dashboard</h2>
  <div class="chart-wrapper">
    <div class="chart-card"><canvas id="pieChart" width="300" height="200"></canvas></div>
    <div class="chart-card"><canvas id="barChart" width="300" height="200"></canvas></div>
  </div>
</div>

<script>
Chart.register({
  id: 'retinaFix',
  beforeInit(chart) {
    const ratio = window.devicePixelRatio || 1;
    const canvas = chart.canvas;
    const ctx = canvas.getContext('2d');
    canvas.width *= ratio;
    canvas.height *= ratio;
    ctx.scale(ratio, ratio);
  }
});

// PIE CHART
const ctx1 = document.getElementById('pieChart');
const grad1 = ctx1.getContext('2d').createLinearGradient(0,0,0,150);
grad1.addColorStop(0,'#ef4444'); grad1.addColorStop(1,'#dc2626');
new Chart(ctx1,{
  type:'doughnut',
  data:{ labels:['Phishing','Benign'], datasets:[{ data:[<?= $total_phishing ?>,<?= $total_benign ?>], backgroundColor:[grad1,'#22c55e'], hoverOffset:10 }]},
  options:{ plugins:{ legend:{position:'bottom'}, title:{display:true,text:'Phishing vs Benign'} }, cutout:'70%' }
});

// BAR CHART
const ctx2=document.getElementById('barChart');
const grad2=ctx2.getContext('2d').createLinearGradient(0,0,0,200);
grad2.addColorStop(0,'#3b82f6'); grad2.addColorStop(1,'#2563eb');
new Chart(ctx2,{
  type:'bar',
  data:{ labels:<?= json_encode(array_keys($top_keywords)) ?>, datasets:[{ label:'Top Triggered Keywords', data:<?= json_encode(array_values($top_keywords)) ?>, backgroundColor:grad2, borderRadius:8 }]},
  options:{ plugins:{legend:{display:false}, title:{display:true,text:'Top Triggered Keywords'}}, scales:{y:{beginAtZero:true}} }
});
</script>
</body>
</html>
