import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Le module importe la configuration de l'application : seules les fonctions pures sont évaluées ici.
const source = readFileSync(new URL("../backend/src/transforms/people.js", import.meta.url), "utf8");
const { takenPlatforms, documentPeople } = new Function(`${source.match(/export function documentPeople[\s\S]*?\n}\n/)[0]}
${source.match(/export const takenPlatforms = [\s\S]*?\)\)\];\n/)[0]}`.replaceAll("export ", "") + "return { takenPlatforms, documentPeople };")();

test("socialscan : seul un compte réellement pris est gardé", () => {
  const row = (platform, success, valid, available) => ({ platform, success, valid, available });
  assert.deepEqual(takenPlatforms({ bob: [row("GitHub", "True", "True", "False"), row("Reddit", "False", "False", "False"), row("GitLab", "True", "True", "True")] }), ["GitHub"]);
});
test("documents : les auteurs viennent des métadonnées, sans doublon", () => {
  const { authors, software } = documentPeople([{ Author: "Camille", Producer: "LibreOffice" }, { Author: "Camille", Creator: ["Noa"], Company: "" }]);
  assert.deepEqual([[...authors], [...software]], [["Camille", "Noa"], ["LibreOffice"]]);
});
