namespace IPPurityMonitor;
public sealed class SettingsForm:Form {
 readonly CheckBox proxyCheck,ippureCheck;
 public bool Proxy=>proxyCheck.Checked;
 public bool EnableIppure=>ippureCheck.Checked;
 public SettingsForm(bool proxyEnabled,bool ippureEnabled){
  Text="设置";Width=500;Height=250;StartPosition=FormStartPosition.CenterParent;FormBorderStyle=FormBorderStyle.FixedDialog;MaximizeBox=false;MinimizeBox=false;
  proxyCheck=new CheckBox{Left=18,Top=18,Width=450,Height=30,Text="使用 Windows 系统代理（非 TUN 模式可尝试）",Checked=proxyEnabled};
  var proxyNote=new Label{Left=38,Top=50,Width=430,Height=28,Text="TUN 模式通常关闭；仅启用系统代理时可尝试开启。"};
  ippureCheck=new CheckBox{Left=18,Top=86,Width=450,Height=30,Text="同时检测 IPPure（默认关闭，仅使用 Ping0）",Checked=ippureEnabled};
  var ippureNote=new Label{Left=38,Top=118,Width=430,Height=38,Text="默认仅用 Ping0，悬停显示地区与风控值/共享人数；如需对比 IPPure 可开启。"};
  var ok=new Button{Text="保存",Left=300,Top=168,Width=78,DialogResult=DialogResult.OK};
  var cancel=new Button{Text="取消",Left=390,Top=168,Width=78,DialogResult=DialogResult.Cancel};
  Controls.AddRange([proxyCheck,proxyNote,ippureCheck,ippureNote,ok,cancel]);AcceptButton=ok;CancelButton=cancel;
 }
}
