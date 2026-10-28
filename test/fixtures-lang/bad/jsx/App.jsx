export function App({html}) {
  setTimeout('stealCookies()', 10);
  return <div dangerouslySetInnerHTML={{__html: html}} onClick={() => eval(window.name)} />;
}
const f = new Function(window.location.hash.slice(1));
