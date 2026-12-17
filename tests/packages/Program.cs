// A program of an empty project: the packages and nothing else (try.sh).
using KmipKit;
using KmipKit.Agility;

System.Console.WriteLine($"kmipkit_c {Kmip.LibraryVersion}, {Kmip.OpenSslVersion}");
var policy = Policy.FromYaml("format: 1\nname: smoke\nrules: []\n");
System.Console.WriteLine($"kmipkit_agility_c read the policy {policy.Name}");
