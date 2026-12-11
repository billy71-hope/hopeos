# hopOS — invite bash : invite Kali deux lignes (même rendu que l'invite zsh).
# Ligne vide avant chaque invite ; cadre vert (utilisateur) / rouge (root).
if [ "$(id -u)" -eq 0 ]; then _hopos_frame=31; _hopos_user=31; _hopos_sym='#'
else _hopos_frame=32; _hopos_user=34; _hopos_sym='$'; fi

_hopos_bash_prompt() {
  local f="\[\e[${_hopos_frame}m\]" u="\[\e[1;${_hopos_user}m\]" z="\[\e[0m\]" b="\[\e[1m\]"
  # Ligne vide avant l'invite (sauf la première).
  if [ -z "$_HOPOS_FIRST" ]; then _HOPOS_FIRST=1; else printf '\n'; fi
  PS1="${f}┌──${debian_chroot:+($debian_chroot)─}${VIRTUAL_ENV:+($(basename $VIRTUAL_ENV))─}(${u}\u㉿\h${z}${f})-[${z}${b}\w${z}${f}]${z}\n${f}└─${z}${b}\[\e[${_hopos_user}m\]${_hopos_sym}${z} "
}
case "$PROMPT_COMMAND" in *_hopos_bash_prompt*) ;; *) PROMPT_COMMAND="_hopos_bash_prompt${PROMPT_COMMAND:+; $PROMPT_COMMAND}" ;; esac
