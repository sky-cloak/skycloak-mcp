package tools

// ProjectInstructions names the workspace the project tools act on.
func (w Workspace) ProjectInstructions() string {
	w = w.sanitized()
	if !w.Known() {
		return ""
	}
	return "The project and app tools act on the Skycloak Platform workspace " + w.label() + ", which is separate from any Managed Keycloak workspace." + w.switchText()
}
