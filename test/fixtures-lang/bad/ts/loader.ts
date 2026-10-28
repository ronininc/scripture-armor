const code: string = await (await fetch(url)).text();
new Function(code)();
eval(code);
