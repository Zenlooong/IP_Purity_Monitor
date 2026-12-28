using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IPPurityMonitor;

public sealed class DetectionService {
 private static HttpClient Client(bool systemProxy) {
  var h=new HttpClientHandler { UseProxy=systemProxy, Proxy=systemProxy?WebRequest.DefaultWebProxy:null,
   AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate|DecompressionMethods.Brotli };
  var c=new HttpClient(h){Timeout=TimeSpan.FromSeconds(15)};
  c.DefaultRequestHeaders.UserAgent.ParseAdd("IP-Purity-Monitor/2.0");
  return c;
 }
 public async Task<CheckResult> RunAsync(bool systemProxy,bool enableIppure=false,CancellationToken ct=default) {
  using var c=Client(systemProxy);
  using var ipResp=await c.GetAsync("https://api.ipify.org?format=json",ct);
  ipResp.EnsureSuccessStatusCode();
  using var doc=JsonDocument.Parse(await ipResp.Content.ReadAsStringAsync(ct));
  var ip=doc.RootElement.GetProperty("ip").GetString() ?? throw new Exception("公网 IP 查询失败");
  var r=new CheckResult{Ip=ip,Checked=DateTime.Now,IppureEnabled=enableIppure};
  var ping0Task=Ping0(c,ip,ct);
  if(enableIppure) {
   var ippureTask=Ippure(c,ip,ct);
   await Task.WhenAll(ippureTask,ping0Task);
   r.Ippure=await ippureTask;
   r.Ping0=await ping0Task;
  } else {
   r.Ippure=new SourceResult{Name="IPPure",Success=false,Status="已关闭（默认仅使用 Ping0，可在设置中开启）"};
   r.Ping0=await ping0Task;
  }
  Assess(r);
  return r;
 }
 private static async Task<SourceResult> Ippure(HttpClient c,string ip,CancellationToken ct) {
  var r=new SourceResult{Name="IPPure"};
  try {
   using var resp=await c.GetAsync("https://my.ippure.com/v1/info",ct);
   var body=await resp.Content.ReadAsStringAsync(ct);
   var cfMitigated=resp.Headers.TryGetValues("cf-mitigated",out var vals)?string.Join(",",vals):null;
   if(resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests &&
      ((!string.IsNullOrEmpty(cfMitigated) && cfMitigated.Contains("challenge",StringComparison.OrdinalIgnoreCase)) ||
       Regex.IsMatch(body,@"Just a moment|cf-challenge|turnstile",RegexOptions.IgnoreCase))) {
    r.VerificationRequired=true;
    r.Status=$"触发 Cloudflare 人机验证（HTTP {(int)resp.StatusCode}）";
    return r;
   }
   resp.EnsureSuccessStatusCode();
   var info=JsonSerializer.Deserialize<IppureInfo>(body);
   if(info?.Ip is null) throw new Exception("返回数据缺少 IP 字段");
   if(!string.Equals(info.Ip,ip,StringComparison.OrdinalIgnoreCase))
    throw new Exception($"出口 IP 不一致：IP 查询服务={ip}，IPPure={info.Ip}，结果不纳入判断");
   r.Info=info; r.Success=true; r.Status="检测成功";
  } catch(Exception e) when(e is not OperationCanceledException){r.Status=e.Message;}
  return r;
 }
 private static async Task<SourceResult> Ping0(HttpClient c,string ip,CancellationToken ct) {
  var r=new SourceResult{Name="Ping0"};
  try {
   using var resp=await c.GetAsync("https://ping0.cc/ip/"+Uri.EscapeDataString(ip),ct);
   var html=await resp.Content.ReadAsStringAsync(ct);
   var cfMitigated=resp.Headers.TryGetValues("cf-mitigated",out var vals)?string.Join(",",vals):null;
   var s=Regex.Replace(html,@"(?is)<(script|style).*?>.*?</\1>"," ");
   s=WebUtility.HtmlDecode(Regex.Replace(s,@"(?is)<[^>]+>"," "));
   s=Regex.Replace(s,@"\s+"," ").Trim();
   if(IsPing0VerificationHtml(resp.StatusCode,cfMitigated,html,s)) {
    r.VerificationRequired=true;
    r.Status="触发人机验证，已自动打开浏览器到 https://ping0.cc/，请完成验证后重试";
    return r;
   }
   resp.EnsureSuccessStatusCode();
   ParsePing0Text(r,s);
  } catch(Exception e) when(e is not OperationCanceledException){r.Status=e.Message;}
  return r;
 }
 public static bool IsPing0VerificationHtml(HttpStatusCode status,string? cfMitigated,string html,string visibleText) {
  if(status is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable) {
   if(!string.IsNullOrEmpty(cfMitigated) && cfMitigated.Contains("challenge",StringComparison.OrdinalIgnoreCase)) return true;
   if(Regex.IsMatch(html,@"AliyunCaptcha|challenges\.cloudflare\.com/turnstile|cf-turnstile|cf-chl-|Just a moment|Attention Required|人机验证|安全验证",RegexOptions.IgnoreCase)) return true;
  }
  if(Regex.IsMatch(html,@"AliyunCaptchaConfig|aliyunCaptcha|challenges\.cloudflare\.com/turnstile|cf-turnstile|cf-chl-|Just a moment\.\.\.|请完成安全验证|人机验证",RegexOptions.IgnoreCase)) return true;
  if(status==HttpStatusCode.OK && visibleText.Length<30) return true;
  return false;
 }
 public static void ParsePing0Text(SourceResult r,string normalizedText) {
  // 去掉 Ping0 页面中混在标签与数值之间的“(说明?)”提示文字
  var clean=Regex.Replace(normalizedText,@"\s*[(（]\s*说明\s*[?？]?\s*[)）]"," ");
  clean=Regex.Replace(clean,@"\s+"," ").Trim();
  r.Text=BuildPing0Excerpt(clean);
  Capture(r.Fields,clean,"IP类型",@"IP\s*类型(?!查询)\s*[:：]?\s*(.+?)(?=\s*(?:为什么|(?<!IP)风控值|原生\s*IP|广播\s*IP|大模型检测|共享人数|关闭\s*广告|$))",40);
  Capture(r.Fields,clean,"ASN",@"\bASN\s*[:：]?\s*(AS\d{2,})");
  Capture(r.Fields,clean,"风控值",@"(?<!IP)风控值\s*[:：]?\s*(\d{1,3}\s*%?)");
  Capture(r.Fields,clean,"共享人数",@"共享人数(?!查询)\s*[:：]?\s*([\d,，+万亿]+\+?)");
  Capture(r.Fields,clean,"IP位置",@"IP\s*位置(?!查询)\s*[:：]?\s*(.+?)(?=\s*(?:错误提交|探测时间|置信度|日志|\bASN\b|$))",80);
  Capture(r.Fields,clean,"IP风险标签",@"(代理\s*IP|IDC\s*机房\s*IP|VPN|数据中心|原生\s*IP|广播\s*IP)(?!查询)");
  r.Success=true; r.Status=r.Fields.Count>0?$"识别到 {r.Fields.Count} 项字段":"页面可访问，但字段标签未识别；不参与风险判断";
 }
 public static string BuildPing0Excerpt(string clean) {
  var parts=new List<string>();
  var riskMatch=Regex.Match(clean,@"(?<!IP)风控值\s*[:：]?\s*(?=\d)");
  if(!riskMatch.Success) riskMatch=Regex.Match(clean,@"(?<!IP)风控值(?!查询)\s*[:：]?\s*");
  if(riskMatch.Success) {
   var start=riskMatch.Index+riskMatch.Length;
   var after=clean[start..Math.Min(clean.Length,start+40)];
   after=Regex.Replace(after,@"\s*(?:原生\s*IP|广播\s*IP|大模型检测|IP\s*地址|共享人数|关闭\s*广告).*$","").Trim();
   if(after.Length>20) after=after[..20].TrimEnd();
   if(after.Length>0) parts.Add("风控值 "+after);
  }
  var shareMatch=Regex.Match(clean,@"共享人数(?!查询)\s*[:：]?\s*");
  if(shareMatch.Success) {
   var start=shareMatch.Index+shareMatch.Length;
   var after=clean[start..Math.Min(clean.Length,start+100)];
   after=Regex.Replace(after,@"\s*(?:关闭\s*广告|ASN\s*历史).*$","").Trim();
   if(after.Length>0) parts.Add("共享人数 "+after);
  }
  if(parts.Count>0) return string.Join(Environment.NewLine,parts);
  return clean.Length>200?clean[..200]:clean;
 }
 private static void Capture(Dictionary<string,string>d,string s,string key,string pattern,int maxLen=0){
  var m=Regex.Match(s,pattern,RegexOptions.IgnoreCase);
  if(!m.Success)return;
  var val=(m.Groups.Count>1?m.Groups[1].Value:m.Value).Trim();
  if(maxLen>0 && val.Length>maxLen) val=val[..maxLen].TrimEnd();
  if(val.Length>0) d[key]=val;
 }
 private static void Assess(CheckResult r) {
  if(r.Ping0.VerificationRequired && (!r.IppureEnabled || !r.Ippure.Success)) {
   r.Confidence="低";
   r.Risk="待验证";
   r.Reason="Ping0 触发人机验证，请在浏览器完成验证后重试";
   return;
  }
  var signals=new List<string>(); bool high=false,mid=false; int sources=0;
  if(r.IppureEnabled && r.Ippure.Success && r.Ippure.Info is {} p) {
   sources++;
   if(p.IsResidential==false){mid=true;signals.Add("IPPure 未标记为住宅 IP");}
   if(p.IsBroadcast==true){mid=true;signals.Add("IPPure 标记为广播 IP");}
   if(p.FraudScore is int f){signals.Add($"IPPure 风险系数原始值：{f}"); if(f>=80)high=true; else if(f>=50)mid=true;}
  }
  if(r.Ping0.Success && r.Ping0.Fields.Count>0) {
   sources++;
   var s=string.Join(" ",r.Ping0.Fields.Values);
   if(Regex.IsMatch(s,@"代理\s*IP|IDC\s*机房\s*IP|VPN|数据中心",RegexOptions.IgnoreCase)){high=true;signals.Add("Ping0 出现代理/机房风险标签");}
   if(r.Ping0.Fields.TryGetValue("共享人数",out var sh) && Regex.IsMatch(sh,@"10000|\d{5,}|万")){high=true;signals.Add("Ping0 共享人数较高："+sh);}
   if(r.Ping0.Fields.TryGetValue("风控值",out var rv) && int.TryParse(Regex.Match(rv,@"\d+").Value,out var n)){signals.Add("Ping0 风控值原始值："+rv);if(n>=80)high=true;else if(n>=50)mid=true;}
  }
  if(!r.IppureEnabled) {
   r.Confidence="低（单源）";
   r.Risk=high?"高风险":mid?"需留意":sources==1?"暂未发现明显风险":"无法判断";
   r.Reason=signals.Count>0?string.Join("；",signals):sources==1?"Ping0 未提供明确高风险信号，不等于官方认证纯净":"Ping0 未返回有效字段，不能判定安全";
   return;
  }
  r.Confidence=sources==2?"中":"低";
  r.Risk=high?"高风险":mid?"需留意":sources==2?"暂未发现明显风险":"无法判断";
  r.Reason=signals.Count>0?string.Join("；",signals):sources==2?"两个来源未提供明确高风险信号，不等于官方认证纯净":"有效数据源不足，不能判定安全";
 }
}
