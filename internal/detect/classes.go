package detect

// Class identifies a detected data class. The dotted names match
// eval/classes.yaml and the policy engine's globs.
type Class uint8

// T1 classes implemented in Phase 2.
const (
	ClassNone Class = iota
	PCIPAN
	PCICVV
	PCIExpiry
	FINIBAN
	FINUSRouting
	GOVUSSSN
	GOVINAadhaar
	SecretAWSAccessKey
	SecretGitHubToken
	SecretSlack
	SecretStripe
	SecretGoogleAPI
	SecretOpenAI
	SecretAnthropic
	SecretJWT
	SecretPrivateKey
	numClasses
)

var classNames = [numClasses]string{
	ClassNone: "NONE", PCIPAN: "PCI.PAN", PCICVV: "PCI.CVV", PCIExpiry: "PCI.EXPIRY", FINIBAN: "FIN.IBAN",
	FINUSRouting: "FIN.US_ROUTING", GOVUSSSN: "GOV.US_SSN", GOVINAadhaar: "GOV.IN_AADHAAR",
	SecretAWSAccessKey: "SECRET.AWS_ACCESS_KEY", SecretGitHubToken: "SECRET.GITHUB_TOKEN", SecretSlack: "SECRET.SLACK",
	SecretStripe: "SECRET.STRIPE", SecretGoogleAPI: "SECRET.GOOGLE_API", SecretOpenAI: "SECRET.OPENAI",
	SecretAnthropic: "SECRET.ANTHROPIC", SecretJWT: "SECRET.JWT", SecretPrivateKey: "SECRET.PRIVATE_KEY",
}

// String returns the dotted class name.
func (c Class) String() string {
	if c < numClasses {
		return classNames[c]
	}
	return "UNKNOWN"
}

// ClassByName resolves a dotted name.
func ClassByName(n string) (Class, bool) {
	for c := Class(1); c < numClasses; c++ {
		if classNames[c] == n {
			return c, true
		}
	}
	return ClassNone, false
}

// AllClasses lists every implemented class.
func AllClasses() []Class {
	out := make([]Class, 0, numClasses-1)
	for c := Class(1); c < numClasses; c++ {
		out = append(out, c)
	}
	return out
}

// Detection is one finalized span of text in a class. Offsets are bytes of the
// decoded text stream (absolute across a whole stream).
type Detection struct {
	Class      Class
	Start, End int
	Conf       uint8 // 0-100
}
