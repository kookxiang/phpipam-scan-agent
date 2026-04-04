package model

type Mode string

const (
	ModeUpdate   Mode = "update"
	ModeDiscover Mode = "discover"
)

type Session struct {
	Token   string
	AgentID string
}

type Job struct {
	JobID              string
	SubnetID           string
	CIDR               string
	Mode               Mode
	ResolveDNS         bool
	ExistingIPs        []string
	ExcludedIPs        []string
	ExistingAddressIDs map[string]string
}

type AliveHost struct {
	IP        string
	Hostname  string
	RTTMS     int64
	AddressID string
}

type ScanAgent struct {
	ID   string
	Name string
	Code string
	Type string
}

type Subnet struct {
	ID             string
	Subnet         string
	Mask           string
	ResolveDNS     bool
	ScanAgent      string
	PingSubnet     bool
	DiscoverSubnet bool
	IsFolder       bool
	MasterSubnetID string
	SectionID      string
	NameserverID   string
}

type Address struct {
	ID          string
	IP          string
	Hostname    string
	LastSeen    string
	ExcludePing bool
}
