// Clickjacking guard, loaded before the page renders. app.css hides the page
// unless <html> has the class "unframed", so a page that frames this one
// (or sandboxes it with scripts off) gets a blank frame to click on.
if (window.top === window.self) document.documentElement.classList.add('unframed')
