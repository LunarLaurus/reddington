// Command settingsdoc prints the settings reference, docs/settings.md, from the declarations in internal/settings.
package main

import (
	"fmt"

	"reddington/internal/settings"
)

func main() {
	fmt.Print(settings.Markdown())
}
