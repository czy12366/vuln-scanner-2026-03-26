package assets

import (
	"embed"
	"io/fs"
	"os"
	"strings"
)

//go:embed wordlists pocs
var embeddedFS embed.FS

// GetWordlist 获取字典内容，优先使用外部文件，否则使用内置
func GetWordlist(externalPath, name string) ([]string, error) {
	var data []byte
	var err error

	if externalPath != "" {
		data, err = os.ReadFile(externalPath)
		if err != nil {
			return nil, err
		}
	} else {
		data, err = embeddedFS.ReadFile("wordlists/" + name)
		if err != nil {
			return nil, err
		}
	}

	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// GetPocFiles 获取POC文件列表，优先使用外部目录，否则使用内置
func GetPocFiles(externalDir string) ([]PocFile, error) {
	if externalDir != "" {
		return loadExternalPocs(externalDir)
	}
	return loadEmbeddedPocs()
}

type PocFile struct {
	Name    string
	Content []byte
}

func loadEmbeddedPocs() ([]PocFile, error) {
	var pocs []PocFile
	err := fs.WalkDir(embeddedFS, "pocs", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		data, err := embeddedFS.ReadFile(path)
		if err != nil {
			return err
		}
		pocs = append(pocs, PocFile{Name: path, Content: data})
		return nil
	})
	return pocs, err
}

func loadExternalPocs(dir string) ([]PocFile, error) {
	var pocs []PocFile
	err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		data, err := os.ReadFile(dir + "/" + path)
		if err != nil {
			return err
		}
		pocs = append(pocs, PocFile{Name: path, Content: data})
		return nil
	})
	return pocs, err
}

// GetPocFilePaths 获取外部POC目录下的所有yaml文件路径（不读取内容），用于流式处理
func GetPocFilePaths(externalDir string) ([]string, error) {
	if externalDir == "" {
		return nil, nil
	}
	var paths []string
	err := fs.WalkDir(os.DirFS(externalDir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		paths = append(paths, externalDir+"/"+path)
		return nil
	})
	return paths, err
}
