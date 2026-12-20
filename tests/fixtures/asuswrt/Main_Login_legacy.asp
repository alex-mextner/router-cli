<!DOCTYPE html>
<html>
<head>
<title>ASUS Login</title>
<script>
// Synthetic, reduced login page of older ASUSWRT firmware: base64 login to login.cgi.
var login_info =  tryParseJSON('{"error_status":"","page":"","lock_time":0,"error_num":0}');
function login(){
    document.form.login_authorization.value = btoa(document.form.login_username.value + ':' + document.form.login_passwd.value);
}
</script>
</head>
<body onload="initial();">
<form method="post" name="form" action="login.cgi" target="hidden_frame">
<input type="hidden" name="login_authorization" value="">
<div class="prod_madelName">RT-AC00</div>
<input type="text" id="login_username" name="login_username">
<input type="password" name="login_passwd">
</form>
</body>
</html>
