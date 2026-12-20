<!DOCTYPE html>
<html>
<head>
<title>ASUS Router - DHCP Server</title>
<script>
// Synthetic, reduced page: the apply form and the script that reads the static-list rows, with
// the same field names as the vendor's page. Not a capture.
var dhcp_staticlist_col = dhcp_staticlist_row[i].split('>');
profile.mac = dhcp_staticlist_col[0].toUpperCase();
profile.ip = dhcp_staticlist_col[1];
profile.dns = (dhcp_staticlist_col[2] == undefined) ? "" : dhcp_staticlist_col[2];
profile.hostname = (dhcp_staticlist_col[3] == undefined) ? "" : dhcp_staticlist_col[3];
</script>
</head>
<body>
<form method="post" name="form" id="ruleForm" action="/start_apply.htm" target="hidden_frame">
<input type="hidden" name="productid" value="RT-AX00">
<input type="hidden" name="current_page" value="Advanced_DHCP_Content.asp">
<input type="hidden" name="next_page" value="Advanced_GWStaticRoute_Content.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply_new">
<input type="hidden" name="action_wait" value="30">
<input type="hidden" name="action_script" value="restart_net_and_phy">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="preferred_lang" value="EN">
<input type="hidden" name="firmver" value="3.0.0">
<input type="hidden" name="lan_ipaddr" value="192.168.0.1">
<input type="hidden" name="lan_netmask" value="255.255.255.0">
<input type="hidden" name="dhcp_staticlist" value="">
<input type="hidden" name="vpnc_dev_policy_list" value="" disabled>
<input type="radio" value="1" name="dhcp_static_x" __STATIC_ON__>Yes
<input type="radio" value="0" name="dhcp_static_x" __STATIC_OFF__>No
<input type="text" name="dhcp_start" value="192.168.0.100">
<input type="text" name="dhcp_end" value="192.168.0.254">
<input type="text" name="dhcp_lease" value="86400">
<input type="text" name="dhcp_dns1_x" value="">
</form>
</body>
</html>
