package main

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

func TestDecoderTestOutputSelectsBothCarriersByName(t *testing.T) {
	messages := []*decode.Message{
		{ID: "tcp", Opcode: "sample", DecoderName: "sample", Payload: []byte("tcp message")},
		{ID: "ws", Opcode: "binary", DecoderName: "sample", Payload: []byte("ws message")},
		{ID: "other", Opcode: "binary", DecoderName: "other", Payload: []byte("other decoder")},
		{ID: "raw", Opcode: "text", Payload: []byte("unclaimed frame")},
	}
	for _, name := range []string{"sample", ""} {
		t.Run("name="+name, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeDecoderMessages(&out, messages, name); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(out.Bytes(), []byte("DecoderName")) {
				t.Fatal("transient decoder provenance leaked into JSON")
			}
			var ids []string
			reader := json.NewDecoder(&out)
			for {
				var message decode.Message
				err := reader.Decode(&message)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, message.ID)
			}
			want := []string{"tcp", "ws"}
			if name == "" {
				want = append(want, "other", "raw")
			}
			if !reflect.DeepEqual(ids, want) {
				t.Fatalf("message IDs=%v want %v", ids, want)
			}
		})
	}
}
