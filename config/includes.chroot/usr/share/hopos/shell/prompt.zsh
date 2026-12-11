# hopOS — invite zsh : invite Kali deux lignes, avec à droite mode · profil · mission.
# Bascule twoline/oneline avec Ctrl+P ; masquage automatique en mode présentation.
PROMPT_EOL_MARK=""
setopt promptsubst
prompt_symbol=㉿
# Repli ASCII si le terminal n'est pas en UTF-8.
case "$LANG$LC_ALL$LC_CTYPE" in *UTF-8*|*utf8*|*UTF8*) ;; *) prompt_symbol='@' ;; esac

: ${PROMPT_ALTERNATIVE:=twoline}
NEWLINE_BEFORE_PROMPT=yes

configure_prompt() {
  case "$PROMPT_ALTERNATIVE" in
    oneline)
      PROMPT=$'${debian_chroot:+($debian_chroot)}%B%F{%(#.red.blue)}%n@%m%b%F{reset}:%B%F{%(#.blue.green)}%~%b%F{reset}%(#.#.$) '
      ;;
    *)
      PROMPT=$'%F{%(#.blue.green)}┌──${debian_chroot:+($debian_chroot)─}${VIRTUAL_ENV:+($(basename $VIRTUAL_ENV))─}(%B%F{%(#.red.blue)}%n'$prompt_symbol$'%m%b%F{%(#.blue.green)})-[%B%F{reset}%(6~.%-1~/…/%4~.%5~)%b%F{%(#.blue.green)}]\n└─%B%(#.%F{red}#.%F{blue}$)%b%F{reset} '
      ;;
  esac
}
configure_prompt

# Ctrl+P : bascule entre invite deux lignes et une ligne (comme Kali).
_hopos_toggle_prompt() {
  [ "$PROMPT_ALTERNATIVE" = oneline ] && PROMPT_ALTERNATIVE=twoline || PROMPT_ALTERNATIVE=oneline
  configure_prompt
  zle reset-prompt 2>/dev/null
}
zle -N _hopos_toggle_prompt 2>/dev/null && bindkey '^P' _hopos_toggle_prompt 2>/dev/null

# Ligne vide avant chaque invite (NEWLINE_BEFORE_PROMPT).
_hopos_newline() { if [ -z "$_HOPOS_FIRST" ]; then _HOPOS_FIRST=1; else print ""; fi; }

# Segment hopOS à droite : mode · profil · mission · coupe-circuit.
_hopos_seg() {
  [ "$NEWLINE_BEFORE_PROMPT" = yes ] && _hopos_newline
  local mode=calme prof="" mission="" ks="" c
  [[ -r ~/.config/hopos/mode ]] && mode=$(<~/.config/hopos/mode)
  [[ -r /run/hopos/profile ]] && prof=$(</run/hopos/profile)
  [[ -r ~/.local/share/hopos/active_mission ]] && mission=$(<~/.local/share/hopos/active_mission)
  [[ -s /run/hopos/killswitch ]] && ks=" ⛨"
  case $mode in mission) c=blue ;; alerte) c=red ;; *) c=green ;; esac
  [[ -e ~/.config/hopos/presentation && -n $mission ]] && mission="•••"
  RPROMPT="%F{$c}${mode}${prof:+ · $prof}${mission:+ · $mission}${ks}%f"
  if [[ -e ~/.config/hopos/presentation ]]; then
    PROMPT=$'%F{green}┌──(%B%F{blue}operateur'$prompt_symbol$'hopos%b%F{green})-[%B%F{reset}%1~%b%F{green}]\n└─%B%F{blue}$%b%F{reset} '
  else
    configure_prompt
  fi
}
autoload -Uz add-zsh-hook 2>/dev/null && add-zsh-hook precmd _hopos_seg
