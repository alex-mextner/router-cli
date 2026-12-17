<html>

<head>
  <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
  <meta http-equiv="X-UA-Compatible" content="IE=edge;chrome=1">
    <meta http-equiv="Pragma" content="no-cache" />
    <title></title>
    <link href="/Cuscss/login.css?202601010000000000000000" media="all" rel="stylesheet" />
    <link href="/Cuscss/english/frame.css?202601010000000000000000" media="all" rel="stylesheet" />
    <script language="JavaScript" src="/resource/common/util.js?202601010000000000000000"></script>
    <script language="JavaScript" src="/resource/common/RndSecurityFormat.js?202601010000000000000000"></script>
    <script language="JavaScript" src="/resource/common/safelogin.js?202601010000000000000000"></script>
    <script type="text/javascript" src="/resource/common/jquery.min.js?202601010000000000000000"></script>
    <script id="langResource" language="JavaScript" src="/frameaspdes/english/ssmpdes.js?202601010000000000000000"></script>
    <script language="JavaScript" type="text/javascript">
      var CfgMode = 'TS2'.toUpperCase();
      var isEncryptLoginData = ('0' === '1');
      var useChallengeCode = '0';
      var randcode = '';
      var FailStat = '0';
      var LoginTimes = '0';
      var ModeCheckTimes = '0';
      var Var_DefaultLang = 'english';
      var Language = Var_DefaultLang;
      var LockLeftTime = '0';
      var errloginlockNum = '3';
      var locklefttimerhandle;
      var ProductName = 'HG8145X6\x2d6Te';
      var smartlanfeature = '0';
      var DBAA1 = '0';
      var IsSmartDev = "0";
      var Var_LastLoginLang = 'english';
      var mngttype = '0';
      var languageList = 'english';
      var ProductType = '1';
      var Ssid1 = '';
      var Ssid2 = '';
      var isLanAccess = '0';
      var pwdLen = '8';
      var defaultUsername = '';
      var defaultPassword = '';
      var checkDeviceSnFlag = "0";
      var isWanAccess = '0';
      var LoginFailedFlag ='0';
      var isBponFlag = '0';

      document.title = ProductName;

      // The page's own login flow, reduced to the requests it makes (synthetic).
      function Submit() {
        var token = ajaxPost('/asp/GetRandCount.asp');
        var Form = new webSubmitForm();
        Form.addParameter('UserName', document.getElementById('txt_Username').value);
        Form.addParameter('PassWord', base64encode(document.getElementById('txt_Password').value));
        Form.addParameter('Language', Language);
        Form.addParameter('x.X_HW_Token', token);
        Form.setAction('/login.cgi');
        Form.submit();
      }
    </script>
</head>

<body onLoad="LoadFrame();">
  <div id="main_wrapper">
    <div id="ProductName">HG8145X6-6Te</div>
    <div id="logininfo">
      <div id="loginuser" class="contentItemlogin">
        <div class="labelBoxlogin"><span id="account" BindText="frame001"></span></div>
        <div class="contenboxlogin"><input type="text" id="txt_Username" name="txt_Username" class="logininputcss" /></div>
      </div>
      <div id="loginpwd" class="contentItemlogin">
        <div class="labelBoxlogin"><span id="Password" BindText="frame002"></span></div>
        <div class="contenboxlogin"><input type="password" autocomplete="off" id="txt_Password" name="txt_Password" class="logininputcss" /></div>
      </div>
      <div class="contenboxlogin"><input type="button" class="greenbuttonBlueBgcss buttonwidth_237px" id="loginbutton" onClick="LoginSubmit(this.id);" value="" BindText="frame003" /></div>
    </div>
    <div id="copyright"><div id="copyrighttext"><span id="footer" BindText="frame015a"></span></div></div>
  </div>
</body>

</html>
