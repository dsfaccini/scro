// Package sigv4 holds the sigv4 host table, the AWS Signature Version 4
// signer with its S3 rules, and the parse of an AWS credential's secret
// (docs/design/aws-proxy.md §3 to §6). Pure: no I/O.
package sigv4

import (
	"regexp"
	"strings"
)

// Gate is the gate a credential on a host of the sigv4 host table carries:
// the AWS gate.
const Gate = "aws"

// Protocol is a service's AWS protocol, botocore's metadata.protocol.
type Protocol string

const (
	ProtocolQuery    Protocol = "query"
	ProtocolEC2      Protocol = "ec2"
	ProtocolJSON     Protocol = "json"
	ProtocolRestJSON Protocol = "rest-json"
	ProtocolRestXML  Protocol = "rest-xml"
)

// Row is what the sigv4 host table says about one host. The values are the
// service's metadata in botocore's service-2.json.
type Row struct {
	// ServiceModel is botocore's service name, which the AWS gate classifies by.
	ServiceModel string `json:"service_model"`
	// SigningName and Region make the signature's credential scope.
	SigningName string   `json:"signing_name"`
	Region      string   `json:"region"`
	Protocol    Protocol `json:"protocol"`
	// APIVersion and XMLNamespace are set on query and ec2 rows only.
	APIVersion   string `json:"api_version,omitempty"`
	XMLNamespace string `json:"xml_namespace,omitempty"`
	// TargetPrefix and JSONVersion are set on json rows only.
	TargetPrefix string `json:"target_prefix,omitempty"`
	JSONVersion  string `json:"json_version,omitempty"`
}

// Signing is a row's signing on the authorize call and the request record
// (docs/seam.md §1): the signing name as service, the region, and the service
// model the AWS gate classifies by.
type Signing struct {
	Service      string `json:"service"`
	Region       string `json:"region"`
	ServiceModel string `json:"service_model"`
}

// Signing returns the row's signing.
func (r Row) Signing() Signing {
	return Signing{Service: r.SigningName, Region: r.Region, ServiceModel: r.ServiceModel}
}

const (
	// RegionPattern is {r}: the aws partition's regionRegex in botocore's
	// partitions.json, ^(us|eu|ap|sa|ca|me|af|il|mx)\-\w+\-\d+$, narrowed to
	// ASCII lowercase. GovCloud (us-gov-…) and the pseudo-region aws-global
	// do not match.
	RegionPattern = `^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-[0-9]+$`
	// BucketPattern is {b}: a bucket name that is one DNS label, with no dot,
	// since S3's wildcard certificate does not match a dotted bucket host.
	BucketPattern = `^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`
)

var (
	regionPattern = regexp.MustCompile(RegionPattern)
	bucketPattern = regexp.MustCompile(BucketPattern)
)

// GlobalRegion is the signing region of the hosts that name no region, such
// as iam.amazonaws.com and s3.amazonaws.com.
const GlobalRegion = "us-east-1"

// Lookup returns the row of the sigv4 host table for host, a lowercase host
// name with no port or with port 443. Every other host, a FIPS, dual-stack or
// other-partition host among them, is not in the table.
func Lookup(host string) (Row, bool) {
	name := strings.TrimSuffix(host, ":443")
	labels, ok := strings.CutSuffix(name, ".amazonaws.com")
	if !ok {
		return Row{}, false
	}
	l := strings.Split(labels, ".")
	switch len(l) {
	case 1:
		switch l[0] {
		case "iam":
			return queryRow("iam", GlobalRegion, "2010-05-08", "https://iam.amazonaws.com/doc/2010-05-08/"), true
		case "sts":
			return stsRow(GlobalRegion), true
		case "s3":
			return s3Row(GlobalRegion), true
		}
	case 2:
		if l[1] == "s3" {
			if bucketPattern.MatchString(l[0]) {
				return s3Row(GlobalRegion), true
			}
			return Row{}, false
		}
		r := l[1]
		if !regionPattern.MatchString(r) {
			return Row{}, false
		}
		switch l[0] {
		case "bedrock-runtime", "bedrock":
			return Row{ServiceModel: l[0], SigningName: "bedrock", Region: r, Protocol: ProtocolRestJSON}, true
		case "sts":
			return stsRow(r), true
		case "secretsmanager":
			return jsonRow("secretsmanager", r, "secretsmanager"), true
		case "ssm":
			return jsonRow("ssm", r, "AmazonSSM"), true
		case "ec2":
			return ec2Row(r), true
		case "servicequotas":
			return jsonRow("servicequotas", r, "ServiceQuotasV20190624"), true
		case "s3":
			return s3Row(r), true
		}
	case 3:
		if bucketPattern.MatchString(l[0]) && l[1] == "s3" && regionPattern.MatchString(l[2]) {
			return s3Row(l[2]), true
		}
	}
	return Row{}, false
}

func queryRow(service, region, version, namespace string) Row {
	return Row{ServiceModel: service, SigningName: service, Region: region, Protocol: ProtocolQuery, APIVersion: version, XMLNamespace: namespace}
}

func stsRow(region string) Row {
	return queryRow("sts", region, "2011-06-15", "https://sts.amazonaws.com/doc/2011-06-15/")
}

func ec2Row(region string) Row {
	return Row{ServiceModel: "ec2", SigningName: "ec2", Region: region, Protocol: ProtocolEC2, APIVersion: "2016-11-15", XMLNamespace: "http://ec2.amazonaws.com/doc/2016-11-15"}
}

func jsonRow(service, region, targetPrefix string) Row {
	return Row{ServiceModel: service, SigningName: service, Region: region, Protocol: ProtocolJSON, TargetPrefix: targetPrefix, JSONVersion: "1.1"}
}

func s3Row(region string) Row {
	return Row{ServiceModel: "s3", SigningName: "s3", Region: region, Protocol: ProtocolRestXML}
}

// IsS3 reports whether r is an S3 row, which S3's own signing rules apply to
// (docs/design/aws-proxy.md §5).
func (r Row) IsS3() bool {
	return r.ServiceModel == "s3"
}

// serviceProtocols are the service models of the table's rows with their
// protocols. TestHostTable pins them to the rows Lookup gives.
var serviceProtocols = map[string]Protocol{
	"bedrock":         ProtocolRestJSON,
	"bedrock-runtime": ProtocolRestJSON,
	"ec2":             ProtocolEC2,
	"iam":             ProtocolQuery,
	"s3":              ProtocolRestXML,
	"secretsmanager":  ProtocolJSON,
	"servicequotas":   ProtocolJSON,
	"ssm":             ProtocolJSON,
	"sts":             ProtocolQuery,
}

// ServiceProtocol returns the protocol of a service model of the sigv4 host
// table; ok is false for a service model no row holds.
func ServiceProtocol(model string) (p Protocol, ok bool) {
	p, ok = serviceProtocols[model]
	return p, ok
}
