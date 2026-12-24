package tools

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var imageOrFont = regexp.MustCompile(`(?i)[\w-]+\.(png|jpe?g|gif|svg|webp|avif|bmp|ico|icns|woff2?|ttf|otf|eot)\b`)

// TestPluginNamesOnlyItsIcon keeps the bundle acceptable to the Claude plugin
// directory, which refuses a plugin when it ships an image or font besides its
// icon, or when any file but the Claude manifest names one.
func TestPluginNamesOnlyItsIcon(t *testing.T) {
	root := filepath.Join("..", "..", "plugins", "skycloak")
	icon := filepath.Join("assets", "logo.png")
	manifest := filepath.Join(".claude-plugin", "plugin.json")

	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == icon {
			return nil
		}
		if imageOrFont.MatchString(rel) {
			t.Errorf("%s: the icon must be the only image or font in the plugin", rel)
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		names := imageOrFont.FindAllString(string(text), -1)
		if rel == manifest {
			if len(names) != 1 || names[0] != filepath.Base(icon) {
				t.Errorf("%s names %q, want only the icon", rel, names)
			}
			return nil
		}
		if len(names) > 0 {
			t.Errorf("%s names %q; only %s may name an image", rel, names, manifest)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no plugin files found")
	}
}
