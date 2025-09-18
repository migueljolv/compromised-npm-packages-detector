const fs = require("fs");

function loadCompromisedList(filePath) {
  const lines = fs.readFileSync(filePath, "utf8").split("\n");
  const compromised = new Set();
  for (let line of lines) {
    line = line.trim();
    if (line && line.includes("@")) {
      compromised.add(line);
    }
  }
  return compromised;
}

function main() {
  if (process.argv.length !== 4) {
    console.error(
      "Usage: node check-compromises-package-lock.js <package-lock.json> <compromised.txt>"
    );
    process.exit(1);
  }

  const lockFile = process.argv[2];
  const compromisedFile = process.argv[3];

  const lockData = JSON.parse(fs.readFileSync(lockFile, "utf8"));
  const compromisedPackages = loadCompromisedList(compromisedFile);
  const found = new Set();
  const nearMisses = new Map(); // packageName -> [installedVersion, compromisedVersions[]]

  console.log(`Loaded ${compromisedPackages.size} compromised package entries`);
  console.log(`Package lock file version: ${lockData.lockfileVersion}`);

  // For near-miss detection, create a map of compromised package names to their versions
  const compromisedByName = new Map();
  for (const compromisedPackage of compromisedPackages) {
    const atIndex = compromisedPackage.lastIndexOf("@");
    if (atIndex > 0) {
      const name = compromisedPackage.substring(0, atIndex);
      const version = compromisedPackage.substring(atIndex + 1);
      if (!compromisedByName.has(name)) {
        compromisedByName.set(name, []);
      }
      compromisedByName.get(name).push(version);
    }
  }
  // Print compromisedByName as a plain object for readability
  // const compromisedByNameObj = Object.fromEntries(compromisedByName);
  // console.log("Compromised by name: ", compromisedByNameObj);

  // Enhanced checking functions that also track near misses
  function checkDependencies(dependencies, path = "") {
    for (const [name, details] of Object.entries(dependencies)) {
      const version = details.version;
      const pkgString = `${name}@${version}`;
      const fullPath = path ? `${path} > ${name}` : name;

      if (compromisedPackages.has(pkgString)) {
        found.add(pkgString);
        console.log(
          `[!] Found compromised package: ${pkgString} (path: ${fullPath})`
        );
      } else if (compromisedByName.has(name)) {
        // Near miss - same package name, different version
        nearMisses.set(name, [version, compromisedByName.get(name)]);
      }

      // Check if this package has any compromised dependencies listed
      if (details.dependencies) {
        checkDependencyList(details.dependencies, fullPath);
        checkDependencies(details.dependencies, fullPath);
      }
    }
  }

  // Enhanced function to check dependency lists
  function checkDependencyList(depList, parentPath) {
    for (const [depName, depVersion] of Object.entries(depList)) {
      // Skip if depVersion is not a string (might be an object with version info)
      if (typeof depVersion !== "string") continue;

      // Handle version ranges by extracting the actual version
      const cleanVersion = depVersion.replace(/^[\^~>=<]/, "");
      const pkgString = `${depName}@${cleanVersion}`;
      const fullPath = `${parentPath} > ${depName} (as dependency)`;

      if (compromisedPackages.has(pkgString)) {
        found.add(pkgString);
        console.log(
          `[!] Found compromised package in dependency list: ${pkgString} (path: ${fullPath})`
        );
      } else if (compromisedByName.has(depName)) {
        // Near miss - same package name, different version
        nearMisses.set(depName, [cleanVersion, compromisedByName.get(depName)]);
      }
    }
  }

  function checkPackages(packages) {
    for (const [pkgPath, details] of Object.entries(packages)) {
      if (!details.version) continue;

      const name = pkgPath.includes("node_modules/")
        ? pkgPath.split("node_modules/").pop()
        : pkgPath;

      const pkgString = `${name}@${details.version}`;

      if (compromisedPackages.has(name)) {
        found.add(pkgString);
        console.log(
          `[!] Found compromised package: ${pkgString} (path: ${pkgPath})`
        );
      } else if (compromisedByName.has(name)) {
        // Near miss - same package name, different version
        nearMisses.set(name, [details.version, compromisedByName.get(name)]);
      }

      // Also check if this package has any compromised dependencies listed
      if (details.dependencies) {
        checkDependencyList(details.dependencies, name);
      }
      if (details.devDependencies) {
        checkDependencyList(details.devDependencies, name);
      }
    }
  }

  if (lockData.dependencies) {
    // npm v6 style
    checkDependencies(lockData.dependencies);
  }
  if (lockData.packages) {
    // npm v7+ style (can exist alongside dependencies in v2 lockfiles)
    checkPackages(lockData.packages);
  }
  if (!lockData.dependencies && !lockData.packages) {
    console.log("No dependencies or packages found in package-lock.json");
  }

  if (found.size > 0) {
    console.log("\n*** SECURITY ALERT ***");
    console.log("Found compromised packages:");
    for (const pkg of Array.from(found).sort()) {
      console.log(" - " + pkg);
    }
  } else {
    console.log("No exact matches for compromised packages found.");
  }

  // Show near misses (same package name, different version)
  if (nearMisses.size > 0) {
    console.log(
      "\nPotential concerns (same package name, different versions):"
    );
    for (const [name, [installedVersion, compromisedVersions]] of nearMisses) {
      console.log(`  ${name}:`);
      console.log(`    Installed: ${installedVersion}`);
      console.log(
        `    Compromised versions: ${compromisedVersions.join(", ")}`
      );
    }
  }
}

main();
