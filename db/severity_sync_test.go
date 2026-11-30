package db

// 线上回归：报告正文里的级别（"严重等级：高危"）从未回写 severity 字段，
// 造成"任务发现显示高危、复测/部分模块显示中危"的不一致。

import "testing"

func TestExtractSeverityFromReport(t *testing.T) {
	cases := map[string]string{
		"## 概述\n**严重等级：高危（high）**。理由：暴露面大": "high",
		"**严重等级：High（高危）**。理由：":            "high",
		"严重等级：中危（Medium）**。理由：登录墙当前有效":     "medium",
		"严重等级**: Medium（中危）**":             "medium",
		"**严重等级**：**High（高危）**｜优先级 9":      "high",
		"严重等级：low**。理由：仅泄露部署拓扑类元信息":        "low",
		"严重等级：critical（严重）":                "critical",
		"严重等级：危急":                          "critical",
		"（正文里没有任何级别声明）":                    "",
	}
	for report, want := range cases {
		if got := extractSeverityFromReport(report); got != want {
			t.Errorf("extract(%q) = %q, want %q", report[:minStr(20, len(report))], got, want)
		}
	}
}

func minStr(a, b int) int {
	if a < b {
		return a
	}
	return b
}
