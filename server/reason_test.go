package server

import (
	"strings"
	"testing"
)

// 线上回归：定级依据原是 CVSS+理由糊成 300 字一整段，读者看着累。
func TestBulletizeReason(t *testing.T) {
	raw := "CVSS 5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）。评审结论: ①暴露面为整组接口而非单点；②无凭据即可读取，利用复杂度低；③但仅泄露元数据不涉及业务数据写入"
	score := cvssScorePart(raw)
	if score != "CVSS 5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）" {
		t.Fatalf("score 段错误: %q", score)
	}
	reason := cvssReasonPart(raw)
	if reason == "" || !strings.HasPrefix(reason, "①") {
		t.Fatalf("reason 段错误: %q", reason)
	}
	pts := bulletizeReason(reason)
	if len(pts) < 3 {
		t.Fatalf("应拆成 3 点以上，实际 %d: %v", len(pts), pts)
	}
	for _, p := range pts {
		if len([]rune(p)) > 90 {
			t.Errorf("分点仍过长(%d 字): %s", len([]rune(p)), p)
		}
	}
	// 无圈码的普通句子也要能拆
	pts2 := bulletizeReason("该接口无鉴权。攻击者可批量读取。影响范围限于元数据。")
	if len(pts2) < 2 {
		t.Fatalf("普通句应可拆: %v", pts2)
	}
	// 空输入不 panic
	if bulletizeReason("") != nil {
		t.Error("空输入应返回 nil")
	}
}
