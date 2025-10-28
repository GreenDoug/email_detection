<?php
// utils.php
function parse_eml($content) {
    $parts = preg_split("/\r?\n\r?\n/", $content, 2);
    $headers_raw = explode("\n", trim($parts[0]));
    $headers = [];
    foreach ($headers_raw as $h) {
        if (strpos($h, ":") !== false) {
            list($key, $val) = explode(":", $h, 2);
            $headers[strtolower(trim($key))] = trim($val);
        }
    }
    $body = isset($parts[1]) ? trim($parts[1]) : '';
    return ["headers" => $headers, "body" => $body];
}

function analyze_email_rule_based($from, $replyto, $subject, $body) {
    $score = 0;
    $reasons = [];
    $features = [];

    $keywords = ["verify","urgent","account","bank","password","click","update","login"];
    foreach ($keywords as $kw) {
        if (stripos($body, $kw) !== false) {
            $score += 1;
            $reasons[] = "Keyword '$kw' detected";
        }
    }

    if ($replyto && $from && strtolower($replyto) !== strtolower($from)) {
        $score += 2;
        $reasons[] = "Reply-to mismatch ($replyto ≠ $from)";
    }

    if (preg_match_all('/https?:\/\/[^\s]+/i', $body, $matches)) {
        foreach ($matches[0] as $url) {
            if (preg_match('/https?:\/\/\d+\.\d+\.\d+\.\d+/', $url)) {
                $score += 2;
                $reasons[] = "URL with IP address detected ($url)";
            }
        }
    }

    $features = [
        "from" => $from,
        "replyto" => $replyto,
        "subject" => $subject,
        "keywords_detected" => count($reasons),
        "url_count" => isset($matches) ? count($matches[0]) : 0
    ];

    return ["score" => $score, "reasons" => $reasons, "features" => $features];
}
?>
