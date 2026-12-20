<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<title>ASUS Login</title>
<script>
// Synthetic, reduced login page: the same form fields and endpoints as ASUSWRT's current
// login page, hand-written. Not a capture.
if('RT-AX00' == 'PRT-AX57_GO')
	document.title = "ASUS Login";
var login_info =  tryParseJSON('{"error_status":"","page":"","lock_time":0,"error_num":0,"last_time_lock_warning":0}');
var remaining_time = login_info.lock_time;
function preLogin(){
    fetch('get_Nonce.cgi', {method: 'POST', body: JSON.stringify({id: randomString(10)})});
}
function login(id, nonce){
    document.form.login_authorization.value = sha256(user + ":" + nonce + ":" + pass + ":" + cnonce);
}
</script>
</head>
<body class="wrapper" onload="initial();">
<form method="post" name="form" action="login_v2.cgi" target="">
<input type="hidden" name="current_page" value="Main_Login.asp">
<input type="hidden" name="login_authorization" value="">
<input type="hidden" name="id" value="">
<input type="hidden" name="cnonce" value="">
<input type="hidden" name="login_captcha" value="">
<div class="prod_madelName">RT-AX00</div>
<input type="text" id="login_username" name="login_username">
<input type="password" name="login_passwd">
</form>
</body>
</html>
