<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Phishing Detector</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
<div class="container">
  <h1>Phishing Email Detection</h1>
  <form action="analyze.php" method="post" enctype="multipart/form-data">
    <label>Upload .eml or .csv:</label>
    <input type="file" name="uploadfile"><br><br>
    <label>Or paste raw email text:</label><br>
    <textarea name="raw_eml" rows="8" cols="80"></textarea><br><br>
    <button type="submit">Analyze</button>
  </form>
</div>
</body>
</html>
