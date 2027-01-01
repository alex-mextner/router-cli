<!-- SYNTHETIC: the layout documented for /html/bbsp/common/getWanDynamicData.asp: it names
     the fields of the rows getwanlist.asp returns -->
function WanIP(domain,Name,ServiceList,ConnectionStatus,ExternalIPAddress,SubnetMask,DefaultGateway,DNSServers)
{
    this.domain = domain;
    this.Name = Name;
    this.ServiceList = ServiceList;
    this.ConnectionStatus = ConnectionStatus;
    this.ExternalIPAddress = ExternalIPAddress;
    this.SubnetMask = SubnetMask;
    this.DefaultGateway = DefaultGateway;
    this.DNSServers = DNSServers;
}
