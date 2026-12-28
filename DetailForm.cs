using System.Text;
using System.Text.RegularExpressions;
using System.Drawing;

namespace IPPurityMonitor;

public sealed class DetailForm:Form {
 readonly RichTextBox box;
 public DetailForm(CheckResult r) {
  Text="IP Purity Monitor - 检测详情";Width=700;Height=680;StartPosition=FormStartPosition.CenterScreen;
  box=new RichTextBox{ReadOnly=true,ScrollBars=RichTextBoxScrollBars.Vertical,Dock=DockStyle.Fill,
   Font=new Font("Microsoft YaHei UI",10),BorderStyle=BorderStyle.None,BackColor=SystemColors.Window};
  Controls.Add(box);Render(r);
 }
 void AddLine(string text,Color? color=null,bool bold=false) {
  box.SelectionStart=box.TextLength;box.SelectionLength=0;
  box.SelectionColor=color??SystemColors.ControlText;
  box.SelectionFont=new Font(box.Font,bold?FontStyle.Bold:FontStyle.Regular);
  box.AppendText(text+Environment.NewLine);
 }
 void Render(CheckResult r) {
  AddLine($"公网 IP：{r.Ip}",null,true);
  AddLine($"检测时间：{r.Checked:yyyy-MM-dd HH:mm:ss}");
  AddLine($"综合判断：{r.Risk}",r.Risk=="高风险"?Color.Red:r.Risk is "需留意" or "待验证"?Color.DarkOrange:Color.DarkGreen,true);
  AddLine($"数据可信度：{r.Confidence}");
  AddLine($"判断依据：{r.Reason}");
  AddLine("");
  AddLine("===== IPPure =====",Color.DarkBlue,true);
  AddLine("状态："+r.Ippure.Status);
  if(r.IppureEnabled && r.Ippure.Info is {} p) {
   AddLine($"ASN：{p.Asn}");AddLine($"组织：{p.AsOrganization}");
   AddLine($"位置：{p.Country}/{p.Region}/{p.City}（国家代码：{p.CountryCode??"未知"}）");
   if(p.FraudScore is int fs)AddLine($"IPPure 系数：{fs}",TrayApp.ScoreColor(fs),true);
   else AddLine("IPPure 系数：未提供",Color.Gray);
   AddLine($"住宅 IP：{p.IsResidential?.ToString()??"未知"}");
   AddLine($"广播属性：{p.IsBroadcast?.ToString()??"未知"}");
  }
  AddLine("");
  AddLine("===== Ping0 =====",Color.DarkBlue,true);
  AddLine("状态："+r.Ping0.Status);
  foreach(var kv in r.Ping0.Fields) {
   if(kv.Key=="风控值") {
    var m=Regex.Match(kv.Value,@"\d+");
    if(int.TryParse(m.Value,out var score)) {
     AddLine($"风控值：{score}",TrayApp.ScoreColor(score),true);
     continue;
    }
   }
   if(kv.Key=="共享人数") {
    AddLine($"共享人数：{FormatShare(kv.Value)}（原始值：{kv.Value}）",null,true);
    continue;
   }
   AddLine($"{kv.Key}：{kv.Value}");
  }
  if(!string.IsNullOrWhiteSpace(r.Ping0.Text)){AddLine("");AddLine("Ping0 关键信息（精简）：");AddLine(r.Ping0.Text);}
  AddLine("");
  AddLine("说明：默认仅使用 Ping0（可在设置中开启 IPPure）；大陆 IP 托盘显示中国国旗，非大陆 IP 直接显示放大后的无背景彩色数字。");
  AddLine("Ping0 触发人机验证时不会自动弹出检测详情，而是自动打开浏览器前往 https://ping0.cc/，验证后请重试。");
  AddLine("本程序为启发式参考，不是官方纯净度认证，也不保证特定网站接受率。");
 }
 static string FormatShare(string raw) {
  var digits=Regex.Replace(raw,@"[^\d]","");
  if(!long.TryParse(digits,out var n))return raw;
  if(n>=10000)return "1w";
  if(n<=0)return "未知";
  if(n<=999)return $"{(n+99)/100}b";
  return $"{n/1000}k";
 }
}
