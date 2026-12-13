package capabilities

import (
	"reflect"
	"testing"
)

func TestSupportedIsSortedAndNamesTheServiceModel(t *testing.T) {
	got := Supported()
	if !reflect.DeepEqual(got, []string{"ipvs.services.v1"}) {
		t.Fatalf("capabilities = %v", got)
	}
	if !Has(IPVSServicesV1) || Has("ipvs.services.v2") || Has("") {
		t.Fatal("Has must only answer yes for listed capabilities")
	}
}
