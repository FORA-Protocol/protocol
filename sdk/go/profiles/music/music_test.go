package music_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/profiles/music"
)

func TestMusicRoundTrip(t *testing.T) {
	for _, c := range loadCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			var m music.Music
			decodeInto(t, c.Input, &m)
			encoded, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			// Compare as generic JSON, so key order does not matter but [] vs absent does.
			var got, want any
			decodeInto(t, encoded, &got)
			decodeInto(t, c.Output, &want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("round trip:\n got  %s\n want %s", encoded, c.Output)
			}
		})
	}
}

// A bpm that is not a whole number is refused, as the schema refuses it. The
// round-trip cases cover the whole numbers written as 90.0 and 1e2.
func TestMusicRefusesBPMThatIsNotAWholeNumber(t *testing.T) {
	for _, in := range []string{
		`{"music.bpm": 90.5}`,
		`{"music.bpm": "90"}`,
		`{"music.bpm": 1e300}`,
		`{"music.bpm": true}`,
	} {
		var m music.Music
		if err := json.Unmarshal([]byte(in), &m); err == nil {
			t.Errorf("%s: decoded to bpm %v, want an error", in, *m.BPM)
		}
	}
}

// Decoding into Music still fills every other field, and a null bpm is absent.
func TestMusicDecodesOtherFieldsWithBPM(t *testing.T) {
	var m music.Music
	in := `{"music.genre": "jazz", "music.vocals": false, "music.bpm": 120.0, "music.mood": []}`
	decodeInto(t, []byte(in), &m)
	genre, vocals, bpm := "jazz", false, 120
	want := music.Music{Genre: &genre, Vocals: &vocals, BPM: &bpm, Mood: []string{}}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("decoded %+v", m)
	}
	if err := json.Unmarshal([]byte(`{"music.bpm": null}`), &m); err != nil || m.BPM != nil {
		t.Fatalf("null bpm: err=%v bpm=%v, want absent", err, m.BPM)
	}
}
