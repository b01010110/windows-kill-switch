using System;
using System.Windows.Forms;

namespace KillSwitch
{
    internal static class Recovery
    {
        [STAThread]
        public static int Main()
        {
            const string title = "Windows Kill Switch • Восстановление";
            if (MessageBox.Show("Удалить фильтры Windows Kill Switch?\n" +
                "Компьютер сможет выходить в сеть напрямую, если другие программы это разрешают.",
                title, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return 0;
            try
            {
                using (var engine = new Engine())
                {
                    engine.Remove();
                    if (engine.Read().Installed) throw new InvalidOperationException("Фильтры всё ещё установлены.");
                }
                MessageBox.Show("Блокировка Windows Kill Switch снята.", title);
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
    }
}
