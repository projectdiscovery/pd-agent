package envconfig

import (
	"testing"
	"time"
)

func TestDurationSettings(t *testing.T) {
	cases := []struct {
		name string
		key  string
		get  func() time.Duration
		def  time.Duration
	}{
		{"enum chunk", KeyEnumChunkTimeout, EnumChunkTimeout, DefaultEnumChunkTimeout},
		{"prefilter", KeyPrefilterTimeout, PrefilterTimeout, DefaultPrefilterTimeout},
		{"chunk drain", KeyChunkDrainTimeout, ChunkDrainTimeout, DefaultChunkDrainTimeout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for val, want := range map[string]time.Duration{"": c.def, "90s": 90 * time.Second, "0": c.def, "-1m": c.def, "nonsense": c.def} {
				t.Setenv(c.key, val)
				if got := c.get(); got != want {
					t.Errorf("%s=%q: got %s, want %s", c.key, val, got, want)
				}
			}
		})
	}
}
