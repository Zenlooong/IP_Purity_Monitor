using Microsoft.Win32;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace IPPurityMonitor;

public sealed class TrayApp : ApplicationContext {
 readonly NotifyIcon tray; readonly ToolStripMenuItem refresh,pause,startup;
 readonly DetectionService service=new(); CheckResult? last; Icon? currentIcon; bool paused,busy,systemProxy,enableIppure;
 const string RunKey=@"Software\Microsoft\Windows\CurrentVersion\Run", AppName="IP Purity Monitor";
 const string Ping0HomeUrl="https://ping0.cc/";
 static readonly Dictionary<string,string> CountryNames=new(StringComparer.OrdinalIgnoreCase) {
  ["CN"]="中国大陆",["HK"]="中国香港",["MO"]="中国澳门",["TW"]="中国台湾",
  ["JP"]="日本",["US"]="美国",["SG"]="新加坡",["KR"]="韩国",
  ["GB"]="英国",["DE"]="德国",["FR"]="法国",["NL"]="荷兰",
  ["CA"]="加拿大",["AU"]="澳大利亚",["NZ"]="新西兰",["RU"]="俄罗斯",
  ["MY"]="马来西亚",["TH"]="泰国",["VN"]="越南",["IN"]="印度",
  ["ID"]="印度尼西亚",["PH"]="菲律宾",["TR"]="土耳其",["CH"]="瑞士",
  ["SE"]="瑞典",["FI"]="芬兰",["NO"]="挪威",["DK"]="丹麦",
  ["IT"]="意大利",["ES"]="西班牙",["PT"]="葡萄牙",["PL"]="波兰",
  ["IE"]="爱尔兰",["AT"]="奥地利",["BE"]="比利时",["LU"]="卢森堡",
  ["CZ"]="捷克",["RO"]="罗马尼亚",["UA"]="乌克兰",["BR"]="巴西",
  ["MX"]="墨西哥",["AR"]="阿根廷",["AE"]="阿联酋",["IL"]="以色列",
  ["ZA"]="南非"
 };

 [DllImport("user32.dll",SetLastError=true)]
 static extern bool DestroyIcon(IntPtr hIcon);

 public TrayApp() {
  refresh=new("立即检测 / 刷新",null,async(_,_)=>await Check());
  pause=new("暂停检测",null,(s,_)=>{paused=!paused;if(s is ToolStripMenuItem item)item.Text=paused?"恢复检测":"暂停检测";});
  startup=new("开机启动",null,(_,_)=>ToggleStartup());
  var menu=new ContextMenuStrip();
  menu.Items.Add(refresh);menu.Items.Add(new ToolStripMenuItem("查看详情",null,(_,_)=>Details()));
  menu.Items.Add(new ToolStripMenuItem("设置",null,(_,_)=>Settings()));
  menu.Items.Add(new ToolStripSeparator());menu.Items.Add(pause);menu.Items.Add(startup);
  menu.Items.Add(new ToolStripSeparator());menu.Items.Add(new ToolStripMenuItem("退出",null,(_,_)=>ExitThread()));
  currentIcon=MakeTextIcon(Color.Gray,"--");
  tray=new NotifyIcon{Icon=currentIcon,Text="IP Purity Monitor：尚未检测",ContextMenuStrip=menu,Visible=true};
  tray.MouseClick+=async(_,e)=>{if(e.Button==MouseButtons.Left)await Check();}; UpdateStartup();
 }

 void SetTrayIcon(Icon newIcon) {
  var old=currentIcon;
  currentIcon=newIcon;
  tray.Icon=newIcon;
  old?.Dispose();
 }

 async Task Check() {
  if(paused||busy)return;busy=true;refresh.Enabled=false;
  SetTrayIcon(MakeTextIcon(Color.DodgerBlue,"..."));tray.Text="IP Purity Monitor：检测中";
  try {
   using var c=new CancellationTokenSource(TimeSpan.FromSeconds(28));
   last=await service.RunAsync(systemProxy,enableIppure,c.Token);
   if(last.Ping0.VerificationRequired) {
    SetTrayIcon(MakeTextIcon(Color.FromArgb(217,138,0),"!"));
    tray.Text=FitTip("Ping0 需人机验证，已打开浏览器，验证后重试");
    OpenPing0Browser();
    return;
   }
   UpdateIcon();
   Details();
  } catch(Exception e) {
   SetTrayIcon(MakeTextIcon(Color.Gray,"ERR"));tray.Text="IP Purity Monitor：检测失败";
   MessageBox.Show(e.Message,"检测失败");
  } finally {busy=false;refresh.Enabled=true;}
 }

 static void OpenPing0Browser() {
  try {
   Process.Start(new ProcessStartInfo(Ping0HomeUrl){UseShellExecute=true});
  } catch(Exception e) {
   MessageBox.Show($"Ping0 需要人机验证，但无法自动打开浏览器：{e.Message}\r\n请手动访问 {Ping0HomeUrl}","打开浏览器失败");
  }
 }

 void UpdateIcon() {
  if(last is null)return;
  tray.Text=BuildTooltip(last);
  // CN means mainland China. HK/MO/TW are not treated as mainland.
  if(IsMainlandChina(last)) {
   SetTrayIcon(MakeChinaFlagIcon());
   return;
  }

  int? score=GetPing0Score(last) ?? (last.IppureEnabled?last.Ippure.Info?.FraudScore:null);
  if(score is int value) SetTrayIcon(MakeTextIcon(ScoreColor(value),value.ToString()));
  else SetTrayIcon(MakeTextIcon(Color.Gray,"N/A"));
 }

 public static string BuildTooltip(CheckResult r) {
  var ping0Score=GetPing0Score(r) is int ps?ps.ToString():"未知";
  var share=GetPing0ShareLabel(r);
  var region=GetRegionLabel(r);
  var line2=$"Ping0 风控 {ping0Score} | 共享 {share}";
  var prefix1=r.IppureEnabled
   ? $"IPPure 系数 {(r.Ippure.Info?.FraudScore is int fs?fs.ToString():"未知")} | "
   : "所在地区：";
  // NotifyIcon.Text 限制最长 63 个字符；超长时优先截断地区，确保第二行完整显示
  var maxRegionLen=Math.Max(0,63-prefix1.Length-2-line2.Length);
  if(region.Length>maxRegionLen) {
   region=maxRegionLen>1?region[..(maxRegionLen-1)]+"…":region[..maxRegionLen];
  }
  return FitTip($"{prefix1}{region}\r\n{line2}");
 }

 public static string GetRegionLabel(CheckResult r) {
  if(r.Ping0.Fields.TryGetValue("IP位置",out var location) && !string.IsNullOrWhiteSpace(location)) {
   var first=location.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
   if(!string.IsNullOrWhiteSpace(first)) {
    if(first=="中国" || string.Equals(first,"China",StringComparison.OrdinalIgnoreCase)) {
     var lower=location.ToLowerInvariant();
     if(lower.Contains("香港") || lower.Contains("hong kong")) return "中国香港";
     if(lower.Contains("澳门") || lower.Contains("澳門") || lower.Contains("macau") || lower.Contains("macao")) return "中国澳门";
     if(lower.Contains("台湾") || lower.Contains("臺灣") || lower.Contains("taiwan")) return "中国台湾";
     return "中国大陆";
    }
    return first;
   }
  }
  var code=r.Ippure.Info?.CountryCode;
  if(!string.IsNullOrWhiteSpace(code)) {
   if(CountryNames.TryGetValue(code,out var cnName)) return cnName;
   try { return new RegionInfo(code).DisplayName; } catch {}
  }
  return !string.IsNullOrWhiteSpace(r.Ippure.Info?.Country)?r.Ippure.Info!.Country!:"未知";
 }

 static bool IsMainlandChina(CheckResult r) {
  var code=r.Ippure.Info?.CountryCode;
  if(string.Equals(code,"CN",StringComparison.OrdinalIgnoreCase)) return true;
  if(!string.IsNullOrWhiteSpace(code)) return false; // HK/MO/TW and other known country codes are not mainland.
  if(!r.Ping0.Fields.TryGetValue("IP位置",out var location)) return false;
  var text=location.ToLowerInvariant();
  bool mentionsChina=text.Contains("中国") || text.Contains("china");
  bool specialRegion=text.Contains("香港") || text.Contains("澳门") || text.Contains("澳門") ||
                     text.Contains("台湾") || text.Contains("臺灣") || text.Contains("hong kong") ||
                     text.Contains("macau") || text.Contains("macao") || text.Contains("taiwan");
  return mentionsChina && !specialRegion;
 }

 static string FitTip(string text)=>text.Length>63?text[..63]:text;
 public static int? GetPing0Score(CheckResult r) {
  if(!r.Ping0.Fields.TryGetValue("风控值",out var raw))return null;
  var m=System.Text.RegularExpressions.Regex.Match(raw,@"\d+");
  return int.TryParse(m.Value,out var n)?n:null;
 }
 public static string GetPing0ShareLabel(CheckResult r) {
  if(!r.Ping0.Fields.TryGetValue("共享人数",out var raw))return "未知";
  if(raw.Contains("万") || raw.Contains("亿"))return "1w";
  var digits=System.Text.RegularExpressions.Regex.Replace(raw,@"[^\d]","");
  if(!long.TryParse(digits,out var n))return raw;
  if(n>=10000)return "1w";
  if(n<=0)return "未知";
  if(n<=999)return $"{(n+99)/100}b";
  return $"{n/1000}k";
 }
 // 兼顾浅色与深色任务栏及详情窗口白底的清晰度
 public static Color ScoreColor(int score)=>score>=70?Color.FromArgb(220,38,38):score>=40?Color.FromArgb(217,138,0):Color.FromArgb(22,163,74);

 public static Bitmap RenderTextBitmap(Color color,string label,int size=64) {
  var result=new Bitmap(size,size,PixelFormat.Format32bppArgb);
  using var temp=new Bitmap(256,128,PixelFormat.Format32bppArgb);
  using(var tg=Graphics.FromImage(temp)) {
   tg.Clear(Color.Transparent);
   tg.TextRenderingHint=TextRenderingHint.AntiAliasGridFit;
   tg.SmoothingMode=SmoothingMode.AntiAlias;
   using var f=new Font("Arial",84f,FontStyle.Bold,GraphicsUnit.Pixel);
   using var br=new SolidBrush(color);
   using var sf=new StringFormat(StringFormat.GenericTypographic){Alignment=StringAlignment.Center,LineAlignment=StringAlignment.Center};
   tg.DrawString(label,f,br,new RectangleF(0,0,temp.Width,temp.Height),sf);
  }

  var bounds=FindAlphaBounds(temp);
  using(var g=Graphics.FromImage(result)) {
   g.Clear(Color.Transparent);
   if(bounds.Width>0 && bounds.Height>0) {
    g.InterpolationMode=InterpolationMode.HighQualityBicubic;
    g.SmoothingMode=SmoothingMode.HighQuality;
    g.PixelOffsetMode=PixelOffsetMode.HighQuality;
    float maxW=size*0.96f,maxH=size*0.92f;
    float scale=Math.Min(maxW/bounds.Width,maxH/bounds.Height);
    float dstW=bounds.Width*scale,dstH=bounds.Height*scale;
    // 3 位数字（如 100）适当微缩字宽以显著增加字高，保证小尺寸下清晰可读
    if(label.Length==3 && label.All(char.IsDigit) && dstH<maxH*0.80f) {
     float targetH=Math.Min(maxH*0.82f,dstH/0.78f);
     float scaleY=targetH/bounds.Height;
     float scaleX=Math.Max(maxW/bounds.Width*0.96f,scaleY*0.76f);
     dstW=Math.Min(maxW,bounds.Width*scaleX);
     dstH=bounds.Height*scaleY;
    }
    var dst=new RectangleF((size-dstW)/2f,(size-dstH)/2f,dstW,dstH);
    g.DrawImage(temp,dst,bounds,GraphicsUnit.Pixel);
   }
  }
  return result;
 }

 static Rectangle FindAlphaBounds(Bitmap bmp) {
  int minX=bmp.Width,minY=bmp.Height,maxX=-1,maxY=-1;
  var rect=new Rectangle(0,0,bmp.Width,bmp.Height);
  var data=bmp.LockBits(rect,ImageLockMode.ReadOnly,PixelFormat.Format32bppArgb);
  try {
   int stride=data.Stride;
   var buf=new byte[stride*bmp.Height];
   Marshal.Copy(data.Scan0,buf,0,buf.Length);
   for(int y=0;y<bmp.Height;y++) {
    int row=y*stride;
    for(int x=0;x<bmp.Width;x++) {
     if(buf[row+x*4+3]>16) {
      if(x<minX)minX=x;if(x>maxX)maxX=x;
      if(y<minY)minY=y;if(y>maxY)maxY=y;
     }
    }
   }
  } finally {
   bmp.UnlockBits(data);
  }
  return maxX<minX?Rectangle.Empty:Rectangle.FromLTRB(minX,minY,maxX+1,maxY+1);
 }

 static Icon BitmapToIcon(Bitmap b) {
  var hIcon=b.GetHicon();
  try {
   using var tmp=Icon.FromHandle(hIcon);
   return (Icon)tmp.Clone();
  } finally {
   DestroyIcon(hIcon);
  }
 }

 static Icon MakeTextIcon(Color color,string label) {
  using var b=RenderTextBitmap(color,label,64);
  return BitmapToIcon(b);
 }

 static Icon MakeChinaFlagIcon() {
  using var b=new Bitmap(64,64);
  using(var g=Graphics.FromImage(b)) {
   g.SmoothingMode=SmoothingMode.AntiAlias;g.Clear(Color.Transparent);
   using var red=new SolidBrush(Color.FromArgb(222,0,0));g.FillEllipse(red,3,3,58,58);
   using var gold=new SolidBrush(Color.FromArgb(255,222,0));
   // Five yellow stars, simplified to remain legible at notification-area size.
   DrawStar(g,gold,20,17,8);
   DrawStar(g,gold,34,11,3.2f);
   DrawStar(g,gold,40,19,3.2f);
   DrawStar(g,gold,39,28,3.2f);
   DrawStar(g,gold,32,35,3.2f);
   using var pen=new Pen(Color.FromArgb(150,80,0,0),2);g.DrawEllipse(pen,3,3,58,58);
  }
  return BitmapToIcon(b);
 }
 static void DrawStar(Graphics g,Brush brush,float cx,float cy,float radius) {
  var pts=new PointF[10];
  for(int i=0;i<10;i++){double a=-Math.PI/2+i*Math.PI/5;float rr=i%2==0?radius:radius*.42f;pts[i]=new PointF(cx+(float)Math.Cos(a)*rr,cy+(float)Math.Sin(a)*rr);}
  g.FillPolygon(brush,pts);
 }

 void Details(){if(last is null){MessageBox.Show("尚未检测。左键单击托盘图标开始检测。");return;}using var f=new DetailForm(last);f.ShowDialog();}
 void Settings(){using var f=new SettingsForm(systemProxy,enableIppure);if(f.ShowDialog()==DialogResult.OK){systemProxy=f.Proxy;enableIppure=f.EnableIppure;}}
 void ToggleStartup(){
  try{using var k=Registry.CurrentUser.OpenSubKey(RunKey,true)??Registry.CurrentUser.CreateSubKey(RunKey);
   if(StartupEnabled())k.DeleteValue(AppName,false);else k.SetValue(AppName,$"\"{Environment.ProcessPath??Application.ExecutablePath}\"");UpdateStartup();
  }catch(Exception e){MessageBox.Show(e.Message,"开机启动设置失败");}
 }
 bool StartupEnabled(){using var k=Registry.CurrentUser.OpenSubKey(RunKey);return k?.GetValue(AppName) is string;}
 void UpdateStartup(){startup.Checked=StartupEnabled();}
 protected override void ExitThreadCore(){tray.Visible=false;tray.Dispose();currentIcon?.Dispose();currentIcon=null;base.ExitThreadCore();}
}
