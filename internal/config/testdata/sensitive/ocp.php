<!DOCTYPE html>
<html>
<head>
	<title>OCP - Opcache Control Panel</title>
	<meta name="ROBOTS" content="NOINDEX,NOFOLLOW,NOARCHIVE" />

<style type="text/css">
	body {background-color: #fff; color: #000;}
	body, td, th, h1, h2 {font-family: sans-serif;}
	pre {margin: 0px; font-family: monospace;}
	a:link,a:visited {color: #000099; text-decoration: none;}
	a:hover {text-decoration: underline;}
	table {border-collapse: collapse; width: 600px; }
	.center {text-align: center;}
	.center table { margin-left: auto; margin-right: auto; text-align: left;}
	.center th { text-align: center !important; }
	.middle {vertical-align:middle;}
	td, th { border: 1px solid #000; font-size: 75%; vertical-align: baseline; padding: 3px; } 
	h1 {font-size: 150%;}
	h2 {font-size: 125%;}
	.p {text-align: left;}
	.e {background-color: #ccccff; font-weight: bold; color: #000; width:50%; white-space:nowrap;}
	.h {background-color: #9999cc; font-weight: bold; color: #000;}
	.v {background-color: #cccccc; color: #000;}
	.vr {background-color: #cccccc; text-align: right; color: #000; white-space: nowrap;}
	.b {font-weight:bold;}
	.white, .white a {color:#fff;} 	
	img {float: right; border: 0px;}
	hr {width: 600px; background-color: #cccccc; border: 0px; height: 1px; color: #000;}
	.meta, .small {font-size: 75%; }
	.meta {margin: 2em 0;}
	.meta a, th a {padding: 10px; white-space:nowrap; }
	.buttons {margin:0 0 1em;}
	.buttons a {margin:0 15px; background-color: #9999cc; color:#fff; text-decoration:none; padding:1px; border:1px solid #000; display:inline-block; width:5em; text-align:center;}
	#files td.v a {font-weight:bold; color:#9999cc; margin:0 10px 0 5px; text-decoration:none; font-size:120%;}
	#files td.v a:hover {font-weight:bold; color:#ee0000;}
	.graph {display:inline-block; width:145px; margin:1em 0 1em 1px; border:0; vertical-align:top;}
	.graph table {width:100%; height:150px; border:0; padding:0; margin:5px 0 0 0; position:relative;}
	.graph td {vertical-align:middle; border:0; padding:0 0 0 5px;}
	.graph .bar {width:25px; text-align:right; padding:0 2px; color:#fff;}
	.graph .total {width:34px; text-align:center; padding:0 5px 0 0;}
	.graph .total div {border:1px dashed #888; border-right:0; height:99%; width:12px; position:absolute; bottom:0; left:17px; z-index:-1;}
	.graph .total span {background:#fff; font-weight:bold;}
	.graph .actual {text-align:right; font-weight:bold; padding:0 5px 0 0;} 
	.graph .red {background:#ee0000;}
	.graph .green {background:#00cc00;}
	.graph .brown {background:#8B4513;}
</style>
<!--[if lt IE 9]><script type="text/javascript" defer="defer">
window.onload=function(){var i,t=document.getElementsByTagName('table');for(i=0;i<t.length;i++){if(t[i].parentNode.className=='graph')t[i].style.height=150-(t[i].clientHeight-150)+'px';}}
</script><![endif]--> 
</head>

<body>
<div class="center">

<h1><a href="?">Opcache Control Panel</a></h1>

<div class="buttons">
	<a href="?ALL=1">Details</a>
	<a href="?FILES=1&GROUP=2&SORT=3">Files</a>
	<a href="?RESET=1" onclick="return confirm('RESET cache ?')">Reset</a>
		<a href="?RECHECK=1" onclick="return confirm('Recheck all files in the cache ?')">Recheck</a>
		<a href="?" onclick="window.location.reload(true); return false">Refresh</a>
</div>

<div class="graph"><div class="h">memory</div><table border="0" cellpadding="0" cellspacing="0"><tr><td rowspan="3" class="total"><span>128M</span><div></div></td><td class="actual">119M</td><td class="bar green" height="93%">93%</td><td>free</td></tr><tr><td class="actual">9M</td><td class="bar brown" height="6%">6%</td><td>used</td></tr><tr><td class="actual">0</td><td class="bar red" height=""></td><td>wasted</td></tr></table></div>
<div class="graph"><div class="h">keys</div><table border="0" cellpadding="0" cellspacing="0"><tr><td rowspan="3" class="total"><span>16K</span><div></div></td><td class="actual">16K</td><td class="bar green" height="99%">99%</td><td>free</td></tr><tr><td class="actual">3</td><td class="bar brown" height=""></td><td>scripts</td></tr><tr><td class="actual">0</td><td class="bar red" height=""></td><td>wasted</td></tr></table></div>
<div class="graph"><div class="h">hits</div><table border="0" cellpadding="0" cellspacing="0"><tr><td rowspan="3" class="total"><span>6</span><div></div></td><td class="actual">3</td><td class="bar green" height="50%">50%</td><td>hits</td></tr><tr><td class="actual">3</td><td class="bar brown" height="50%">50%</td><td>misses</td></tr><tr><td class="actual">0</td><td class="bar red" height=""></td><td>blacklist</td></tr></table></div>
<div class="graph"><div class="h">restarts</div><table border="0" cellpadding="0" cellspacing="0"><tr><td rowspan="3" class="total"><span>0</span><div></div></td><td class="actual">0</td><td class="bar green" height=""></td><td>manual</td></tr><tr><td class="actual">0</td><td class="bar brown" height=""></td><td>keys</td></tr><tr><td class="actual">0</td><td class="bar red" height=""></td><td>memory</td></tr></table></div>
<h2>general</h2><table border="0" cellpadding="3" width="600"><tr><td class="e">Host</td><td class="v">app.example.com</td></tr><tr><td class="e">PHP Version</td><td class="v">PHP 8.3.38 cli-server  Linux</td></tr><tr><td class="e">Opcache Version</td><td class="v">Zend OPcache 8.3.38</td></tr></table><table>
<tr><td class="e">Opcode Caching </td><td class="v">Up and Running </td></tr>
<tr><td class="e">Optimization </td><td class="v">Enabled </td></tr>
<tr><td class="e">SHM Cache </td><td class="v">Enabled </td></tr>
<tr><td class="e">File Cache </td><td class="v">Disabled </td></tr>
<tr><td class="e">JIT </td><td class="v">Disabled </td></tr>
<tr><td class="e">Startup </td><td class="v">OK </td></tr>
<tr><td class="e">Shared memory model </td><td class="v">mmap </td></tr>













<tr><td class="e">Start time </td><td class="v">2026-12-24T02:44:40+0000 </td></tr>
<tr><td class="e">Last restart time </td><td class="v">none </td></tr>
<tr><td class="e">Last force restart time </td><td class="v">none </td></tr>
</table><table border="0" cellpadding="3" width="600"><tr><td class="e">Uptime</td><td class="v">20 seconds </td></tr></table><h2 id="memory">memory</h2><table border="0" cellpadding="3" width="600"><tr><td class="e">Used Memory</td><td class="v">8.8M</td></tr><tr><td class="e">Free Memory</td><td class="v">119.2M</td></tr><tr><td class="e">Wasted Memory</td><td class="v">0</td></tr><tr><td class="e">Current Wasted Percentage</td><td class="v">0</td></tr></table><h2 id="statistics">statistics</h2><table border="0" cellpadding="3" width="600"><tr><td class="e">Num Cached Scripts</td><td class="v">3</td></tr><tr><td class="e">Num Cached Keys</td><td class="v">3</td></tr><tr><td class="e">Max Cached Keys</td><td class="v">16229</td></tr><tr><td class="e">Hits</td><td class="v">3</td></tr><tr><td class="e">Oom Restarts</td><td class="v">0</td></tr><tr><td class="e">Hash Restarts</td><td class="v">0</td></tr><tr><td class="e">Manual Restarts</td><td class="v">0</td></tr><tr><td class="e">Misses</td><td class="v">3</td></tr><tr><td class="e">Blacklist Misses</td><td class="v">0</td></tr><tr><td class="e">Blacklist Miss Ratio</td><td class="v">0</td></tr><tr><td class="e">Opcache Hit Rate</td><td class="v">50</td></tr></table><div class="meta">
	<a href="http://files.zend.com/help/Zend-Server-6/content/zendoptimizerplus.html">directives guide</a> | 
	<a href="http://files.zend.com/help/Zend-Server-6/content/zend_optimizer+_-_php_api.htm">functions guide</a> | 
	<a href="https://wiki.php.net/rfc/optimizerplus">wiki.php.net</a> |
	<a href="http://pecl.php.net/package/ZendOpcache">pecl</a> | 
	<a href="https://github.com/zend-dev/ZendOptimizerPlus/">Zend source</a> | 		
	<a href="https://gist.github.com/ck-on/4959032/?ocp.php">OCP latest</a>
</div>
