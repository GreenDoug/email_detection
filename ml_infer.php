<?php
// ml_infer.php
function ml_infer($body, $rule_score) {
    $json_path = __DIR__ . "/model_export/model.json";
    if (!file_exists($json_path)) return null;

    $model = json_decode(file_get_contents($json_path), true);
    if (!$model) return null;

    $coef = $model['coef'][0];
    $intercept = $model['intercept'][0];
    $vocab = $model['vocab'];

    // Build simple term vector
    $words = preg_split('/\W+/', strtolower($body));
    $word_counts = array_count_values($words);
    $vec = array_fill(0, count($vocab)+1, 0);

    foreach ($vocab as $term => $idx) {
        if (isset($word_counts[$term])) {
            $vec[$idx] = $word_counts[$term];
        }
    }

    $vec[count($vocab)] = $rule_score;

    // Logistic Regression
    $sum = $intercept;
    foreach ($vec as $i => $v) {
        if (isset($coef[$i])) $sum += $v * $coef[$i];
    }

    $prob = 1 / (1 + exp(-$sum));
    return round($prob, 3);
}
?>
