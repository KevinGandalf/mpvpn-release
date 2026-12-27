package osupdate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Grace: how late a planned run may still start (the box was busy or its
// clock jumped). Later than that it is skipped – a box switched on in the
// morning must not start last night's upgrade and reboot.
const Grace = time.Hour

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// Schedule is a recurring maintenance window in the box's local time.
type Schedule struct {
	week  [7]bool
	month []int // days of the month (1-28)
	h, m  int
}

// ParseSchedule reads days ("daily", weekdays "mon,thu" or days of the month
// "1,15") and a time "HH:MM".
func ParseSchedule(days, at string) (Schedule, error) {
	var s Schedule
	t, err := time.Parse("15:04", strings.TrimSpace(at))
	if err != nil {
		return s, fmt.Errorf("time: HH:MM (e.g. 03:30)")
	}
	s.h, s.m = t.Hour(), t.Minute()
	days = strings.ToLower(strings.TrimSpace(days))
	if days == "daily" {
		s.week = [7]bool{true, true, true, true, true, true, true}
		return s, nil
	}
	week := false
	for _, d := range strings.FieldsFunc(days, func(r rune) bool { return r == ',' || r == ' ' }) {
		if i := slices.Index(weekdays, d); i >= 0 {
			s.week[i], week = true, true
			continue
		}
		// 29-31 do not exist in every month
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 28 {
			return s, fmt.Errorf("days: daily, weekdays (mon,tue,wed,thu,fri,sat,sun) or days of the month (1-28)")
		}
		s.month = append(s.month, n)
	}
	if week == (len(s.month) > 0) {
		return s, fmt.Errorf("days: daily, weekdays (mon,tue,wed,thu,fri,sat,sun) or days of the month (1-28)")
	}
	return s, nil
}

// Next is the first start after now.
func (s Schedule) Next(now time.Time) time.Time {
	for i := 0; i < 63; i++ {
		t := time.Date(now.Year(), now.Month(), now.Day()+i, s.h, s.m, 0, 0, now.Location())
		if (s.week[t.Weekday()] || slices.Contains(s.month, t.Day())) && t.After(now) {
			return t
		}
	}
	return time.Time{}
}

// ParsePlan reads the time of a one-off run: "2026-12-30 03:00" (or with a T)
// in the box's local time. It must be in the future.
func ParsePlan(s string, now time.Time) (time.Time, error) {
	s = strings.Replace(strings.TrimSpace(s), "T", " ", 1)
	t, err := time.ParseInLocation("2006-01-02 15:04", s, now.Location())
	if err != nil {
		return t, fmt.Errorf("planned time: YYYY-MM-DD HH:MM")
	}
	if !t.After(now) {
		return t, fmt.Errorf("the planned time is in the past")
	}
	if t.After(now.AddDate(1, 0, 0)) {
		return t, fmt.Errorf("the planned time is more than a year away")
	}
	return t, nil
}
