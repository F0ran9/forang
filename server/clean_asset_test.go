package server

// 线上回归：任务描述里被平台注入的上传附件块（路径+worker 指引）
// 不应出现在交付报告的封面/资产列表里。

import (
	"strings"
	"testing"
)

func TestCleanAssetDesc(t *testing.T) {
	raw := "对这个小程序反编译的源代码进行审计\n【上传文件（绝对路径）】 worker 可用 Read/Bash 按路径打开：\n- /opt/mixcx/data/drafts/3e4a5b98-2080-44ee-8865-3575666af332/uploads/4.rar（2.3 MB）"
	want := "对这个小程序反编译的源代码进行审计"
	if got := cleanAssetDesc(raw); got != want {
		t.Fatalf("cleanAssetDesc = %q, want %q", got, want)
	}
	// 普通描述不受影响
	if got := cleanAssetDesc("测试 http://www.zjmiit.com"); got != "测试 http://www.zjmiit.com" {
		t.Fatalf("普通描述被误改: %q", got)
	}
	// 只剩内部块时回退原文（不产空资产）
	only := "【上传文件（绝对路径）】\n- /opt/mixcx/data/drafts/x/uploads/a.rar"
	if got := cleanAssetDesc(only); got != only {
		t.Fatalf("剥空时应回退原文: %q", got)
	}
	// 带域名的正常描述 + 附件块：域名保留
	mix := "对 www.example.com 的渗透测试\n【上传文件（绝对路径）】 worker 可用 Read/Bash 打开：\n- /opt/mixcx/data/drafts/y/uploads/b.zip（1 KB）"
	if got := cleanAssetDesc(mix); got != "对 www.example.com 的渗透测试" {
		t.Fatalf("混合描述清洗错: %q", got)
	}
}

// 线上回归（12-02）：封面系统名走 cleanCoverName，而它不认平台注入块，
// 导致资产表已净化、封面仍显示整段【上传文件…】+ /opt 路径。
func TestCoverNameStripsUploadBlock(t *testing.T) {
	raw := "对这个小程序反编译的源代码进行审计\n【上传文件（绝对路径）】 worker 可用 Read/Bash 按路径打开：\n- /opt/mixcx/data/drafts/3e4a5b98/uploads/4.rar（2.3 MB）"
	got := cleanCoverName(cleanAssetDesc(raw))
	if strings.Contains(got, "上传文件") || strings.Contains(got, "/opt/mixcx") {
		t.Fatalf("封面系统名仍含内部块: %q", got)
	}
	if got != "对这个小程序反编译的源代码进行审计" {
		t.Fatalf("封面系统名 = %q", got)
	}
}
