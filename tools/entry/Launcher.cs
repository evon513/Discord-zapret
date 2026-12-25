using System;
using System.IO;
using System.Diagnostics;
using System.Windows.Forms;
using System.Reflection;

[assembly: AssemblyTitle("DC")]
[assembly: AssemblyDescription("Выборочное подключение")]
[assembly: AssemblyVersion("1.0.10.0")]

static class Entry {
    [STAThread] static int Main(){
        try{
            string folder=AppDomain.CurrentDomain.BaseDirectory;
            string panel=Path.Combine(folder,@"tools\DCSettings.exe");
            using(Process.Start(new ProcessStartInfo(panel){UseShellExecute=false,WorkingDirectory=folder})){}
            return 0;
        }catch{
            MessageBox.Show(@"Не удалось открыть DC. Оставь DC.exe рядом с папкой tools и проверь наличие tools\DCSettings.exe.","DC",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            return 1;
        }
    }
}
