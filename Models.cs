using System.Text.Json.Serialization;
namespace IPPurityMonitor;
public sealed class IppureInfo {
 [JsonPropertyName("ip")] public string? Ip {get;set;}
 [JsonPropertyName("asn")] public int? Asn {get;set;}
 [JsonPropertyName("asOrganization")] public string? AsOrganization {get;set;}
 [JsonPropertyName("country")] public string? Country {get;set;}
 [JsonPropertyName("countryCode")] public string? CountryCode {get;set;}
 [JsonPropertyName("region")] public string? Region {get;set;}
 [JsonPropertyName("city")] public string? City {get;set;}
 [JsonPropertyName("fraudScore")] public int? FraudScore {get;set;}
 [JsonPropertyName("isResidential")] public bool? IsResidential {get;set;}
 [JsonPropertyName("isBroadcast")] public bool? IsBroadcast {get;set;}
}
public sealed class SourceResult {
 public string Name {get;set;}="";
 public bool Success {get;set;}
 public bool VerificationRequired {get;set;}
 public string Status {get;set;}="";
 public IppureInfo? Info {get;set;}
 public Dictionary<string,string> Fields {get;set;}=new();
 public string Text {get;set;}="";
}
public sealed class CheckResult {
 public string Ip {get;set;}="";
 public DateTime Checked {get;set;}=DateTime.Now;
 public bool IppureEnabled {get;set;}
 public SourceResult Ippure {get;set;}=new(){Name="IPPure"};
 public SourceResult Ping0 {get;set;}=new(){Name="Ping0"};
 public string Risk {get;set;}="无法判断";
 public string Confidence {get;set;}="低";
 public string Reason {get;set;}="有效数据不足";
}
