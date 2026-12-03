package defblind

import (
	"encoding/xml"
	"strconv"
	"strings"
	"time"
)

// DefenderChannel is Defender's own event log.
const DefenderChannel = "Microsoft-Windows-Windows Defender/Operational"

// DefenderQuery picks the events Parse reads: 5007 (a setting changed) and
// 5013 (Tamper Protection blocked a change).
const DefenderQuery = "*[System[(EventID=5007 or EventID=5013)]]"

type defenderEvent struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// ParseDefender reads one of Defender's events (its XML) for the changes in
// it. Anything else, a change back (an exclusion removed, protection on
// again), or one ABA doesn't watch: none.
//
// 5007, "Microsoft Defender Antivirus Configuration has changed": Old Value
// and New Value are "HKLM\SOFTWARE\Microsoft\Windows Defender\<setting> =
// <value>" (an exclusion: "...\Exclusions\Paths\C:\evil = 0x0"; added when
// it's in New Value only). 5013, "Tamper Protection blocked a change":
// Value is the setting, "= (Current)" for one it kept as it was, Changed
// Type "Blocked" or "Ignored" (a policy value it didn't apply).
func ParseDefender(x string) []Change {
	var ev defenderEvent
	if err := xml.Unmarshal([]byte(x), &ev); err != nil {
		return nil
	}
	at, _ := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.SystemTime)
	if at.IsZero() {
		at = time.Now()
	}
	data := map[string]string{}
	for _, d := range ev.Data {
		data[d.Name] = strings.TrimSpace(d.Value)
	}
	switch ev.System.EventID {
	case 5007:
		setting, value, ok := splitSetting(data["New Value"])
		if !ok {
			return nil
		}
		if old, oldValue, ok := splitSetting(data["Old Value"]); ok && strings.EqualFold(old, setting) && oldValue == value {
			return nil
		}
		if c, ok := settingChange(setting, value, false, at); ok {
			return []Change{c}
		}
	case 5013:
		setting, value, ok := splitSetting(data["Value"])
		if !ok {
			return nil
		}
		if c, ok := settingChange(setting, value, true, at); ok {
			return []Change{c}
		}
	}
	return nil
}

// splitSetting splits "HKLM\...\Name = value" (the value may hold " = "
// itself; the name, an exclusion's path, may hold anything but that).
func splitSetting(s string) (setting, value string, ok bool) {
	i := strings.LastIndex(s, " = ")
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+3:]), true
}

// settingChange is the change for Defender's setting (a registry path:
// HKLM\SOFTWARE\Microsoft\Windows Defender\..., or the same under
// HKLM\SOFTWARE\Policies\...) set to value (as Defender writes it: "0x1",
// "(Current)").
func settingChange(setting, value string, blocked bool, at time.Time) (Change, bool) {
	low := strings.ToLower(setting)
	policy := strings.Contains(low, `\policies\`)
	if i := strings.Index(low, `\exclusions\`); i >= 0 {
		if blocked {
			return Change{}, false
		}
		rest := setting[i+len(`\exclusions\`):]
		list, target, ok := strings.Cut(rest, `\`)
		if !ok {
			return Change{}, false
		}
		return exclusionChange(list, target, setting, policy, at)
	}
	name := setting
	if i := strings.LastIndex(setting, `\`); i >= 0 {
		name = setting[i+1:]
	}
	v := int64(-1)
	if f := strings.Fields(strings.ReplaceAll(value, "(", " (")); len(f) > 0 {
		if n, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(f[0]), "0x"), 16, 64); err == nil {
			v = n
		}
	}
	if blocked && strings.Contains(strings.ToLower(value), "not applicable") && v >= 0 {
		// A policy value Tamper Protection ignored: there is one, set to v.
		if c, ok := protectionChange(name, v, setting, policy, false, at); ok {
			c.Blocked = true
			c.What = strings.Replace(c.What, "switched off", "tried to switch off", 1) + "; Tamper Protection ignored it"
			return c, true
		}
		return Change{}, false
	}
	return protectionChange(name, v, setting, policy, blocked, at)
}
