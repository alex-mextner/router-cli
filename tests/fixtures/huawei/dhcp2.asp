<!-- SYNTHETIC: the layout documented for /html/bbsp/dhcpservercfg/dhcp2.asp; the DHCP server
     record's class name and fields (TR-098 LANHostConfigManagement) are an assumption. -->
<script language="JavaScript" type="text/javascript">
function stipaddr(domain,enable,ipaddr,subnetmask)
{
    this.domain = domain;
    this.enable = enable;
    this.ipaddr = ipaddr;
    this.subnetmask = subnetmask;
}
function stDhcpMainCfg(domain,DHCPServerEnable,MinAddress,MaxAddress,DHCPLeaseTime,DNSServers,DomainName)
{
    this.domain = domain;
    this.DHCPServerEnable = DHCPServerEnable;
    this.MinAddress = MinAddress;
    this.MaxAddress = MaxAddress;
    this.DHCPLeaseTime = DHCPLeaseTime;
    this.DNSServers = DNSServers;
    this.DomainName = DomainName;
}
var ipaddrs = new Array(new stipaddr("InternetGatewayDevice.LANDevice.1.LANHostConfigManagement.IPInterface.1","1","192.168.0.1","255.255.255.0"),
null);
var dhcpMain = new Array(new stDhcpMainCfg("InternetGatewayDevice.LANDevice.1.LANHostConfigManagement","1","192.168.0.2","192.168.0.254","86400","192.168.0.39,192.168.0.1","lan"),
null);
</script>
