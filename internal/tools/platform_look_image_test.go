package tools

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// onePixelPNG is a valid PNG file.
func onePixelPNG(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var pngBase64 = func() string {
	var b bytes.Buffer
	_ = png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 1, 1)))
	return base64.StdEncoding.EncodeToString(b.Bytes())
}()

func TestUploadBackgroundImage(t *testing.T) {
	l := newStubLook()
	data := onePixelPNG(t)
	res, out, err := uploadBackgroundImageHandler(l)(t.Context(), nil, UploadBackgroundImageInput{ProjectID: "p1", ImageBase64: base64.StdEncoding.EncodeToString(data)})
	if err != nil || res.IsError || out.ContentType != "image/png" || out.Size != len(data) {
		t.Fatalf("res=%q out=%+v err=%v", resultText(res), out, err)
	}
	if l.sentType != "image/png" || !bytes.Equal(l.sentData, data) {
		t.Fatalf("sent %q %d bytes", l.sentType, len(l.sentData))
	}
	if txt := resultText(res); !strings.Contains(txt, "Nothing is live") {
		t.Fatalf("text %q", txt)
	}
}

func TestUploadBackgroundImageRefusals(t *testing.T) {
	tooBig := base64.StdEncoding.EncodeToString(make([]byte, platform.MaxBackgroundImageBytes+1))
	for name, in := range map[string]UploadBackgroundImageInput{
		"no project":   {ImageBase64: pngBase64},
		"no image":     {ProjectID: "p1"},
		"not base64":   {ProjectID: "p1", ImageBase64: "%%%"},
		"not an image": {ProjectID: "p1", ImageBase64: base64.StdEncoding.EncodeToString([]byte("hello"))},
		"too large":    {ProjectID: "p1", ImageBase64: tooBig},
	} {
		l := newStubLook()
		res, _, err := uploadBackgroundImageHandler(l)(t.Context(), nil, in)
		if err != nil || !res.IsError || len(l.calls) != 0 {
			t.Errorf("%s: res=%q calls=%v err=%v", name, resultText(res), l.calls, err)
		}
	}
}

func TestGetAndDeleteBackgroundImage(t *testing.T) {
	l := newStubLook()
	l.image = platform.BackgroundImage{ContentType: "image/jpeg", Width: 1600, Height: 900, Size: 1234}
	res, out, err := getBackgroundImageHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError || out.Width != 1600 || !strings.Contains(resultText(res), "1600x900") {
		t.Fatalf("res=%q out=%+v err=%v", resultText(res), out, err)
	}
	res, out2, err := deleteBackgroundImageHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError || !out2.Deleted || l.calls[len(l.calls)-1] != "delete-image p1" {
		t.Fatalf("res=%q out=%+v calls=%v err=%v", resultText(res), out2, l.calls, err)
	}
	res, _, _ = deleteBackgroundImageHandler(l)(t.Context(), nil, ProjectInput{})
	if !res.IsError {
		t.Fatal("empty project accepted")
	}
}

func TestUploadBackgroundImageAcceptsOtherBase64Forms(t *testing.T) {
	data := onePixelPNG(t)
	std := base64.StdEncoding.EncodeToString(data)
	forms := map[string]string{
		"unpadded":   base64.RawStdEncoding.EncodeToString(data),
		"url safe":   base64.URLEncoding.EncodeToString(data),
		"url unpad":  base64.RawURLEncoding.EncodeToString(data),
		"data: head": "data:image/png;base64," + std,
	}
	for name, in := range forms {
		l := newStubLook()
		res, _, err := uploadBackgroundImageHandler(l)(t.Context(), nil, UploadBackgroundImageInput{ProjectID: "p1", ImageBase64: in})
		if err != nil || res.IsError || !bytes.Equal(l.sentData, data) {
			t.Fatalf("%s: res=%q err=%v", name, resultText(res), err)
		}
	}
}

func TestUploadBackgroundImageRefusesOversizedInputBeforeDecoding(t *testing.T) {
	l := newStubLook()
	in := strings.Repeat("!", 4*platform.MaxBackgroundImageBytes)
	res, _, _ := uploadBackgroundImageHandler(l)(t.Context(), nil, UploadBackgroundImageInput{ProjectID: "p1", ImageBase64: in})
	if !res.IsError || !strings.Contains(resultText(res), "2 MB") {
		t.Fatalf("res=%q", resultText(res))
	}
}
