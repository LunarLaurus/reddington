package lift

// Switches are the switch sets worth trying a near miss under. It is empty for a compiler nothing is known of.
func (d Dialect) Switches() []string { return d.SwitchSets }
