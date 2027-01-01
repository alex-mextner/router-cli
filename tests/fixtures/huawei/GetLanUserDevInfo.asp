<!-- SYNTHETIC: the layout documented for /html/bbsp/common/GetLanUserDevInfo.asp -->
function USERDevice(domain,IpAddr,MacAddr,Port,IpType,DevType,DevStatus,PortType,Time,HostName)
{
    this.domain = domain;
    this.IpAddr = IpAddr;
    this.MacAddr = MacAddr;
    this.Port = Port;
    this.IpType = IpType;
    this.DevType = DevType;
    this.DevStatus = DevStatus;
    this.PortType = PortType;
    this.Time = Time;
    this.HostName = HostName;
}
var UserDevinfo = new Array(new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.1","192.168.0.50","02:00:00:00:00:10","LAN1","DHCP","Unknown","Online","ETH","7200","synthetic\x2dpc"),
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.2","192.168.0.51","02:00:00:00:00:11","SSID1","DHCP","Unknown","Online","WIFI","3600","synthetic\x2dphone"),
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.3","192.168.0.52","02:00:00:00:00:12","SSID5","DHCP","Unknown","Online","WIFI","60","synthetic\x2dtv"),
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.4","192.168.0.53","02:00:00:00:00:13","LAN3","Static","Unknown","Online","ETH","0",""),
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.5","192.168.0.54","02:00:00:00:00:14","LAN2","DHCP","Unknown","Offline","ETH","0","synthetic\x2dold"),
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.2","192.168.0.51","02:00:00:00:00:11","SSID1","DHCP","Unknown","Online","WIFI","3599","synthetic\x2dphone"),
null);
