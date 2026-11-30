
class LoginManager {
private:
    
    string login_password;
    int question_number = 0;
    string security_answer;
    string master_key;
    string diary_secret_key;
    string diary_key_verifier;

    // 문자열의 모든 문자가 허용한 ASCII 영문자, 숫자, 기호인지 확인함
    bool ContainsOnlyAllowedCharacters(const string& text) const {
        // int 반복문으로 문자열의 글자 위치를 처음부터 끝까지 확인함
        for (int i = 0; i < text.length(); i++) {
            char ch = text[i];
            bool is_uppercase = (ch >= 'A' && ch <= 'Z');
            bool is_lowercase = (ch >= 'a' && ch <= 'z');
            bool is_digit = (ch >= '0' && ch <= '9');
            bool is_symbol = (ch >= '!' && ch <= '/') ||
                            (ch >= ':' && ch <= '@') ||
                            (ch >= '[' && ch <= '`') ||
                            (ch >= '{' && ch <= '~');
            if (!is_uppercase && !is_lowercase && !is_digit && !is_symbol) {
                return false;
            }
        }
        return true;
    }

    // 마스터키가 숫자 네 자리로만 이루어졌는지 확인함
    bool IsFourDigitMasterKey(const string& key) const {
        // 글자 수가 네 자리가 아니면 바로 실패 처리함
        if (key.length() != 4) {
            return false;
        }

        // 네 글자를 하나씩 확인해 숫자 범위 밖의 문자가 있는지 검사함
        for (string::size_type i = 0; i < key.length(); i++) {
            if (key[i] < '0' || key[i] > '9') {
                return false;
            }
        }

        // 길이와 모든 글자 검사를 통과했으므로 올바른 마스터키로 처리함
        return true;
    }