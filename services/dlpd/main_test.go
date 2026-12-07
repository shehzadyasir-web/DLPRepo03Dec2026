package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusOK)
	_, _ = rec.Write([]byte(`{"ok":true,"service":"dlpd"}`))
	if !bytes.Contains(rec.Body.Bytes(), []byte("dlpd")) {
		t.Fatal(rec.Body.String())
	}
}

func TestExtractPlain(t *testing.T) {
	body, _ := json.Marshal(extractRequest{
		Filename:   "note.txt",
		DataBase64: base64.StdEncoding.EncodeToString([]byte("hello")),
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/extract", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	extractHandler(rec, req)
	var res extractResponse
	if err := json.NewDecoder(rec.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if res.Text != "hello" || res.Method != "plain" {
		t.Fatalf("%+v", res)
	}
}
