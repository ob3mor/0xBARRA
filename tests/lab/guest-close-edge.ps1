# Lab: closes the browser windows the download checks left on the console, and reports what windows the
# signed-in user's session has.
$closed = @(Get-Process msedge -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' })
$closed | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
'closed ' + $closed.Count + ' browser processes; windows now: ' + ((Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' -and $_.MainWindowTitle } | ForEach-Object { $_.ProcessName + ':' + $_.MainWindowTitle }) -join ' | ')
'downloads left: ' + ((Get-ChildItem 'C:\Users\barralab\Downloads' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { $_.Name }) -join ', ')
Get-ChildItem 'C:\Users\barralab\Downloads' -Filter '*.crdownload' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
