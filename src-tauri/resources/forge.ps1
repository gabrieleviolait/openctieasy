param([Parameter(Mandatory=$true)][ValidateSet('status','setup','start','stop','repair','reveal','connector','verify','backup','restore','open','runtime','stats','checkUpdate','uninstall','logs')][string]$Action)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:phase='initialize'
# Use redirected streams, not console code-page APIs: the desktop child has no console.
function Write-Response($value) {
 $bytes=[Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Depth 30 -Compress))
 $stream=[Console]::OpenStandardOutput()
 try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush() } finally { $stream.Dispose() }
}
try {
Add-Type -AssemblyName System.Security
$root=Join-Path $env:LOCALAPPDATA 'CTIForge'
$vault=Join-Path $root 'vault.dpapi'
$manifest=Join-Path $root 'compose.lock.json'
$empty=Join-Path $root 'empty.env'
foreach($name in @('COMPOSE_PROFILES','COMPOSE_FILE','COMPOSE_ENV_FILES','COMPOSE_PROJECT_NAME','COMPOSE_DISABLE_ENV_FILE','COMPOSE_REMOVE_ORPHANS','COMPOSE_IGNORE_ORPHANS','DOCKER_HOST','DOCKER_CONTEXT')){[Environment]::SetEnvironmentVariable($name,$null,'Process')}
$docker=Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe'
$reader=[IO.StreamReader]::new([Console]::OpenStandardInput(),[Text.Encoding]::UTF8)
try { $inputJson=$reader.ReadToEnd() } finally { $reader.Dispose() }
$p=if($inputJson){ConvertFrom-Json $inputJson}else{[pscustomobject]@{}}
$keys=@('mitre','datasets','stix','export','urlhaus','threatfox')
$volumes=@('esdata','redisdata','s3data','amqpdata')
$entropy=[Text.Encoding]::UTF8.GetBytes('CTIForge/v1')
function Protect([byte[]]$bytes){return ,([Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser))}
function Unprotect([byte[]]$bytes){return ,([Security.Cryptography.ProtectedData]::Unprotect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser))}
function Write-Utf8($path,$value){[IO.File]::WriteAllText($path,$value,[Text.UTF8Encoding]::new($false))}
function Write-Vault($obj){$b=Protect ([Text.Encoding]::UTF8.GetBytes(($obj|ConvertTo-Json -Depth 20 -Compress))); $tmp="$vault.new"; [IO.File]::WriteAllBytes($tmp,$b); if(Test-Path $vault){[IO.File]::Replace($tmp,$vault,$null)}else{[IO.File]::Move($tmp,$vault)}}
function Read-Vault {if(!(Test-Path $vault)){throw 'Setup required.'}; $obj=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString((Unprotect ([IO.File]::ReadAllBytes($vault))))); if($obj.project -notmatch '^ctiforge-[a-f0-9]{12}$'){throw 'Unsafe data project identifier.'}; return $obj}
function Secret { $b=New-Object byte[] 32; $r=[Security.Cryptography.RandomNumberGenerator]::Create(); try{$r.GetBytes($b)}finally{$r.Dispose()}; return [BitConverter]::ToString($b).Replace('-','').ToLowerInvariant() }
function Init-Root {if(!(Test-Path $root)){New-Item -ItemType Directory -Path $root|Out-Null}; if((Get-Item $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe data directory.'}; $acl=Get-Acl $root; $acl.SetAccessRuleProtection($true,$false); $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User; $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $acl.SetAccessRule($rule); Set-Acl $root $acl; Write-Utf8 $empty ''}
function D {
 param([string[]]$Arguments)
 if(!(Test-Path $docker)){throw 'Docker Desktop not installed.'}
 # Windows PowerShell 5.1 can turn ordinary Docker stderr progress into
 # NativeCommandError when ErrorActionPreference is Stop. Scope Continue
 # to this function only; still require a successful native exit code.
 $ErrorActionPreference='Continue'
 if(!$script:contextVerified){
  $endpoint=& $docker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}' 2>$null
  if($LASTEXITCODE -ne 0 -or $endpoint -ne 'npipe:////./pipe/dockerDesktopLinuxEngine'){throw 'Docker Desktop Linux local context required.'}
  $script:contextVerified=$true
 }
 $out=& $docker --context desktop-linux @Arguments 2>$null
 $code=$LASTEXITCODE
 if($code -ne 0){throw ('Docker operation failed: '+$Arguments[0]+' (exit '+$code+')')}
 return $out
}
function Environment-For($v){ foreach($prop in $v.env.PSObject.Properties){if($prop.Name -notmatch '^FORGE_[A-Z0-9_]+$'){throw 'Unsafe data environment key.'};[Environment]::SetEnvironmentVariable($prop.Name,[string]$prop.Value,'Process')} }
function C {param([string[]]$Arguments); D (@('compose','--project-name',$v.project,'--project-directory',$root,'--env-file',$empty,'-f',$manifest)+$Arguments)}
function Start-Stack { $script:phase='start-and-wait'; $args2=@(); foreach($k in $keys){if($v.enabled -contains $k){$args2+=@('--profile',$k)}}; C ($args2+@('up','-d','--wait','--wait-timeout','600','--pull','never'))|Out-Null}
function All-Profiles {return @('--profile','mitre','--profile','datasets','--profile','stix','--profile','export','--profile','urlhaus','--profile','threatfox')}
function Local-Api($query){$r=Invoke-RestMethod -Uri 'http://127.0.0.1:18080/graphql' -Method Post -Headers @{Authorization=('Bearer '+$v.env.FORGE_ADMIN_TOKEN)} -ContentType 'application/json' -Body (@{query=$query}|ConvertTo-Json -Compress) -TimeoutSec 20 -MaximumRedirection 0; if($r.errors){throw 'GraphQL query rejected; verify OpenCTI schema and token.'}; return $r.data}
function Require-Confirm($phrase){if($p.confirm -cne $phrase){throw 'Explicit confirmation required.'}}
function Resolve-Image($img){D @('pull',$img)|Out-Null; $dig=(D @('image','inspect','--format','{{index .RepoDigests 0}}',$img)|Select-Object -First 1); if($dig -notmatch '^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$'){throw 'Image digest unavailable.'}; return $dig}
function Lock-Connector($key){$template=Get-Content $manifest -Raw|ConvertFrom-Json;$svc=$template.services.('connector-'+$key);if($svc.image -notmatch '@sha256:[0-9a-f]{64}$'){$svc.image=Resolve-Image $svc.image;Write-Utf8 $manifest ($template|ConvertTo-Json -Depth 30)}}
function Lock-Images { $script:phase='load-compose-template'; $template=Get-Content (Join-Path $PSScriptRoot 'compose.json') -Raw|ConvertFrom-Json; foreach($service in $template.services.PSObject.Properties){if(!$service.Value.profiles){$script:phase='pull-and-lock-'+$service.Name; $service.Value.image=Resolve-Image $service.Value.image} }; $script:phase='write-compose-lock'; Write-Utf8 $manifest ($template|ConvertTo-Json -Depth 30)}
function Status { $ready=$false; $memory=0; try{$memory=[long](D @('info','--format','{{.MemTotal}}')); $ready=$true}catch{}; $rows=@(); if($ready -and (Test-Path $manifest) -and (Test-Path $vault)){try{$script:v=Read-Vault; Environment-For $v; $rows=@(C ((All-Profiles)+@('ps','-a','--format','json'))|ForEach-Object {ConvertFrom-Json $_}|ForEach-Object {$_}|Select-Object Service,State,Health,Status)}catch{}}; return @{configured=(Test-Path $vault); locked=(Test-Path $manifest); docker=$ready; wsl= (Test-Path (Join-Path $env:SystemRoot 'System32\wsl.exe')); memory=$memory; rows=$rows; enabled=@($v.enabled|Where-Object {$_}); url='http://127.0.0.1:18080'; path=$root}}
function Binary-Docker([string[]]$arguments,[byte[]]$data=$null){$psi=New-Object Diagnostics.ProcessStartInfo; $psi.FileName=$docker; $psi.Arguments='--context desktop-linux '+($arguments -join ' '); $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true; $psi.RedirectStandardInput=$true; $proc=[Diagnostics.Process]::Start($psi); $err=$proc.StandardError.ReadToEndAsync(); if($data){$proc.StandardInput.BaseStream.Write($data,0,$data.Length)}; $proc.StandardInput.Close(); $stream=New-Object IO.MemoryStream; $buf=New-Object byte[] 65536; try{while(($n=$proc.StandardOutput.BaseStream.Read($buf,0,$buf.Length)) -gt 0){if($stream.Length+$n -gt 134217728){$proc.Kill(); throw 'Volume exceeds 128 MiB backup limit.'}; $stream.Write($buf,0,$n)}; $proc.WaitForExit(); if($proc.ExitCode -ne 0){throw 'Volume transfer failed.'}; return ,$stream.ToArray()}finally{$stream.Dispose();$proc.Dispose()}}
 $v=$null
 if($Action -eq 'status'){ $result=Status }
 elseif($Action -eq 'runtime'){Start-Process 'https://docs.docker.com/desktop/setup/install/windows-install/'; $result=@{message='Official runtime installation guide opened.'}}
 elseif($Action -eq 'open'){Start-Process 'http://127.0.0.1:18080';$result=@{message='Browser opened.'}}
 elseif($Action -eq 'setup'){
  Require-Confirm 'INSTALL'; $script:phase='initialize-vault-directory'; Init-Root
  if(Test-Path $vault){throw 'Existing Forge vault; use Start or Repair.'}
  $script:phase='validate-prerequisites'; if((D @('info','--format','{{.OSType}}')) -ne 'linux'){throw 'Linux Docker engine required.'}
  if([long](D @('info','--format','{{.MemTotal}}')) -lt 8589934592){throw 'Docker needs at least 8 GiB assigned.'}
  if(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue){throw 'Port 18080 already occupied; other installations are untouched.'}
  if($p.email -notmatch '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'){throw 'Valid email required.'}
  $profile=if($p.profile -eq 'standard'){'standard'}else{'essential'}; if($profile -eq 'standard' -and [long](D @('info','--format','{{.MemTotal}}')) -lt 12884901888){throw 'Docker needs at least 12 GiB assigned for Standard.'}
  $script:phase='generate-credentials'; $b=New-Object byte[] 32; $rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($b)}finally{$rng.Dispose()}
  $e=[ordered]@{FORGE_EMAIL=$p.email; FORGE_PASSWORD=('Forge!'+(Secret)); FORGE_ADMIN_TOKEN=[guid]::NewGuid().ToString(); FORGE_ENCRYPTION=[Convert]::ToBase64String($b); FORGE_HEALTH=(Secret); FORGE_STORAGE=(Secret); FORGE_AMQP=(Secret); FORGE_HEAP=if($profile -eq 'standard'){'4G'}else{'2G'}; FORGE_NODE=if($profile -eq 'standard'){'4096'}else{'2048'}; FORGE_WORKERS=if($profile -eq 'standard'){'2'}else{'1'}}
  foreach($k in $keys){$e['FORGE_'+$k.ToUpper()+'_ID']=[guid]::NewGuid().ToString();$e['FORGE_'+$k.ToUpper()+'_TOKEN']='disabled'}
  $e['FORGE_URLHAUS_AUTH']='disabled';$e['FORGE_THREATFOX_AUTH']='disabled'; $v=[pscustomobject]@{project=('ctiforge-'+[guid]::NewGuid().ToString('N').Substring(0,12));env=[pscustomobject]$e;enabled=@()}
  $script:phase='save-encrypted-vault'; Write-Vault $v; $script:phase='prepare-vault-environment'; Environment-For $v; Lock-Images; Start-Stack; $script:phase='read-status'; $result=Status
 }
 elseif($Action -eq 'restore'){
  Require-Confirm 'RESTORE'; Init-Root
  if(Test-Path $vault){throw 'Restore requires a fresh Forge profile; existing data is not overwritten.'}
  $file=Join-Path $root 'backup.ctiforge'; if((Test-Path $file) -and (Get-Item $file).Length -gt 805306368){throw 'Volume exceeds backup size limit.'}; if(!(Test-Path $file)){throw 'Place backup.ctiforge in the Forge folder first.'}
  $archive=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString((Unprotect ([IO.File]::ReadAllBytes($file)))))
  if($archive.format -ne 1){throw 'Unsupported backup format.'}; $v=$archive.vault; $v.project='ctiforge-'+[guid]::NewGuid().ToString('N').Substring(0,12)
  $template=ConvertFrom-Json $archive.manifest;$baseline=Get-Content (Join-Path $PSScriptRoot 'compose.json') -Raw|ConvertFrom-Json; foreach($s in $template.services.PSObject.Properties){if($s.Value.image -notmatch '^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$'){if(!$s.Value.profiles -or $v.enabled -contains $s.Value.profiles[0] -or $s.Value.image -ne $baseline.services.($s.Name).image){throw 'Invalid backup image lock.'};continue};D @('pull',$s.Value.image)|Out-Null}
  Write-Utf8 $manifest $archive.manifest; Write-Vault $v; Environment-For $v
  $helper=$template.services.redis.image
  foreach($name in $volumes){$volume=$v.project+'_'+$name; D @('volume','create','--label',('com.docker.compose.project='+$v.project),'--label',('com.docker.compose.volume='+$name),$volume)|Out-Null; $bytes=[Convert]::FromBase64String($archive.data.$name); Binary-Docker @('run','--rm','-i','--network','none','-v',"${volume}:/data",$helper,'tar','-xpf','-','-C','/data') $bytes|Out-Null}
  Start-Stack;$result=Status
 }
 else{
  $script:phase='read-encrypted-vault'; $v=Read-Vault; $script:phase='prepare-vault-environment'; Environment-For $v
  switch($Action){
   'start' {Start-Stack;$result=Status}
   'stop' {C ((All-Profiles)+@('stop'))|Out-Null;$result=Status}
   'repair' {if(!(Test-Path $manifest)){Lock-Images}; $script:phase='validate-compose-lock'; C ((All-Profiles)+@('config','--quiet'))|Out-Null;Start-Stack;$result=Status}
   'reveal' {Require-Confirm 'REVEAL';$result=@{email=$v.env.FORGE_EMAIL;password=$v.env.FORGE_PASSWORD;note='Initial password only; may differ after in-app rotation.'}}
   'connector' {if($keys -notcontains $p.key){throw 'Unknown connector.'}; $k=[string]$p.key; if($p.enable -eq $true){if($k -in @('urlhaus','threatfox')){if($p.auth -notmatch '^[A-Za-z0-9_-]{10,256}$'){throw 'Provide a separate feed Auth-Key.'};$v.env.('FORGE_'+$k.ToUpper()+'_AUTH')=$p.auth};if($p.token -notmatch '^[A-Za-z0-9_-]{20,200}$' -or $p.token -eq $v.env.FORGE_ADMIN_TOKEN){throw 'Provide a separate service account token, not the bootstrap admin token.'};$v.env.('FORGE_'+$k.ToUpper()+'_TOKEN')=$p.token; Lock-Connector $k;$v.enabled=@(@($v.enabled)+$k|Select-Object -Unique);Write-Vault $v;Environment-For $v;C @('--profile',$k,'up','-d','--no-deps','--pull','never',('connector-'+$k))|Out-Null}else{C @('--profile',$k,'stop',('connector-'+$k))|Out-Null;$v.enabled=@($v.enabled|Where-Object {$_ -ne $k});$v.env.('FORGE_'+$k.ToUpper()+'_TOKEN')='disabled';if($k -in @('urlhaus','threatfox')){$v.env.('FORGE_'+$k.ToUpper()+'_AUTH')='disabled'};Write-Vault $v};$result=Status}
   'verify' {switch($p.mission){'api'{$data=Local-Api 'query { me { id } }';$ok=[bool]$data.me.id};'mitre'{$data=Local-Api 'query { attackPatterns(first: 1) { edges { node { id } } } }';$ok=@($data.attackPatterns.edges).Count -gt 0 -and [bool]$data.attackPatterns.edges[0].node.id};'report'{$data=Local-Api 'query { reports(first: 1) { edges { node { id } } } }';$ok=@($data.reports.edges).Count -gt 0 -and [bool]$data.reports.edges[0].node.id};default{throw 'Unknown mission.'}};$result=@{verified=$ok}}
   'stats' {$ids=@(C ((All-Profiles)+@('ps','-q')));$result=@{stats=if($ids.Count){@(D (@('stats','--no-stream','--format','{{json .}}')+$ids)|ForEach-Object{ConvertFrom-Json $_}|Select-Object Name,CPUPerc,MemUsage)}else{@()}}}
   'logs' {$rows=@(C ((All-Profiles)+@('ps','-a','--format','json'))|ForEach-Object {ConvertFrom-Json $_}|ForEach-Object {$_}|Select-Object Service,State,Health,ExitCode);$result=@{rows=$rows;message='Raw logs intentionally not returned; may contain credentials.'}}
   'checkUpdate' {$result=@{message='Image digest lock is immutable. Consult official release notes; no unverified automatic upgrades.'};Start-Process 'https://github.com/OpenCTI-Platform/opencti/releases'}
   'backup' {Require-Confirm 'BACKUP';$dest=Join-Path $root 'backup.ctiforge';if(Test-Path $dest){throw 'Backup already exists; move it before making another.'};$current=Status;if(!(@($current.rows|Where-Object {$_.Service -eq 'opencti' -and $_.Health -eq 'healthy'}).Count)){throw 'Backup requires a healthy running instance.'};$template=Get-Content $manifest -Raw|ConvertFrom-Json;$data=[ordered]@{};C ((All-Profiles)+@('stop'))|Out-Null;try{foreach($name in $volumes){$volume=$v.project+'_'+$name;D @('volume','inspect',$volume)|Out-Null;$data[$name]=[Convert]::ToBase64String((Binary-Docker @('run','--rm','--network','none','-v',"${volume}:/data:ro",$template.services.redis.image,'tar','-cpf','-','-C','/data','.')))};$bundle=@{format=1;vault=$v;manifest=(Get-Content $manifest -Raw);data=$data};$bytes=Protect ([Text.Encoding]::UTF8.GetBytes(($bundle|ConvertTo-Json -Depth 30 -Compress)));$dest=Join-Path $root 'backup.ctiforge';if(Test-Path $dest){throw 'Backup already exists; move it before making another.'};[IO.File]::WriteAllBytes($dest,$bytes); $check=Unprotect ([IO.File]::ReadAllBytes($dest));if($check.Length -eq 0){throw 'Backup validation failed.'};$result=@{path=$dest;message='DPAPI encrypted backup created.'}}finally{Start-Stack}}
   'uninstall' {Require-Confirm 'REMOVE CONTAINERS';C ((All-Profiles)+@('down'))|Out-Null;$result=@{message='Forge containers removed; volumes and vault preserved.'}}
  }
 }
 Write-Response $result;exit 0
}catch{ $msg=$_.Exception.Message; if($msg -notmatch '^(Setup required|Docker Desktop|Docker operation|Existing Forge|Linux Docker|Docker needs|Port 18080|Valid email|Image digest|Unsafe data|Explicit confirmation|Restore requires|Place backup|Unsupported backup|Invalid backup|Volume transfer|Volume exceeds|Unknown connector|Provide a separate|GraphQL query|Unknown mission|Backup already|Backup requires|Backup validation)'){ $msg='Operation failed. Check local Windows/Docker prerequisites; sensitive details suppressed.' }; $stage=$script:phase; if($stage -notmatch '^[a-z0-9-]+$'){$stage='unknown'}; $kind=$_.Exception.GetType().Name; if($kind -notmatch '^[A-Za-z0-9_]+$'){$kind='UnknownException'}; $line=[int]$_.InvocationInfo.ScriptLineNumber; Write-Response @{error=($msg+' [phase: '+$stage+'; '+$kind+'; line '+$line+']')};exit 1 }
