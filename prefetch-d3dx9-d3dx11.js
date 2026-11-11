 const getName = filePath => filePath.split(/[/\\]/).pop().toLowerCase();

const checkFiles = (directory, callback) => walk(directory, async file => callback(file));

const detected = [
   "d3dx9_43.dll", 
   "d3dx11_43.dll",
];

const whitelistApps = [
    "fivem", "gta5.exe", "acs.exe", "pico_park.exe", "3dsmax.exe", "darksoulsiii.exe", "legobatman3_dx11.exe", "nvcontainer.exe", "blacksquadgame.exe", 
    "payday2_win32_release.exe", "dxsetup.exe", "infinst.exe", "redm", "tos.exe", "limbo.exe", "fcadefbneo.exe", "apb.exe", "infestationlauncher.exe",
    "zula.exe", "performance_test.exe", "blackshot.exe", "legoninjago_dx11.exe", "bh6.exe", "patcher_cf.exe", "legomarvelavengers_dx11.exe",
    "farcry4.exe", "rerev2.exe", "arma3_x64.exe", "legobatman3.exe", "legomarvel.exe", "webviewprocess_x64.exe", "pointblank.exe", "fifa14.exe", "letsview.exe",
    "dayz_x64.exe", "crossfire.exe", "grandchase.exe", "facelift_x64.exe", "farcry3_d3d11.exe", "lunar client.exe", "sekiro.exe", "gta_sa.exe", "cb.exe"
];

const processFiles = async () => {
   try {
      await checkFiles("C:/Windows/Prefetch", async file => {
         const fileName = file.substring(file.lastIndexOf("\\") + 1).toLowerCase();
         if (fileName.endsWith(".pf")) {
            const a = await prefetch(file);
            const accessedFiles = a.files_accessed.map(f => f.toLowerCase());
            let foundDlls = new Map();

            if (whitelistApps.some(whitelist => fileName.includes(whitelist))) {
               return;
            }

            accessedFiles.forEach(accessedFile => {
               const cleanedFileName = getName(accessedFile);
               if (detected.includes(cleanedFileName)) {
                  const exeName = fileName.substring(0, fileName.lastIndexOf("-"));
                  if (!foundDlls.has(exeName)) {
                     foundDlls.set(exeName, []);
                  }
                  foundDlls.get(exeName).push(cleanedFileName);
               }
            });

            if (foundDlls.size > 0) {
               let recent = Array.isArray(a.last_run_times) ? Math.max(...a.last_run_times) : a.last_run_times;
               
               foundDlls.forEach((dlls, exe) => {
                  result(`3o557azp2j4sqtacsoqk [[${exe}]] f3fskf4ygwjm9e2vvdpq`, severe);
               });
            }
         }
      });

   } catch (error) {
      console.error(error);
   }
};

processFiles();üÕT